/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import {
  analyzeAnsible, analyzeCloudFormation, analyzeCloudJson,
  analyzeCloudText, analyzeCompose, analyzeDockerfile,
  analyzeGithubWorkflow, analyzeGitlabCi, analyzeHelmValues,
  analyzeImageSbom, analyzeJenkinsfile, analyzeKubernetes,
  analyzeTerraform, detectCloudFormat, parseDockerfile,
  parseImageRef, parseYamlDocuments, parseYamlDocumentsDetailed,
  scanSecrets, secretFindings, CLOUD_LIMITS,
} from "./cloud.js";
import type { CloudAssessment, CloudFinding } from "./cloud.js";
import type { IntelStore } from "./intel.js";
import { redact } from "./tools.js";
import type { LocalizedText, Severity } from "./types.js";

/** Phase 56 — Advanced Configuration & Infrastructure Security
 * Analyzer. EXTENSION of the Phase 29 Cloud/Container/Kubernetes
 * engine (85 CLD-* rules preserved untouched): this module adds
 * INFRA-* gap rules, parser upgrades (YAML anchors/aliases/merge
 * in cloud.ts; HCL expression subset, CloudFormation YAML,
 * Helm template indicators, Bicep subset, CDK/Pulumi construct
 * patterns here) and project-level cross-file checks.
 * OFFLINE static analysis only: infrastructure scripts are never
 * executed, containers/images are never built, pulled or run,
 * nothing is deployed, no cloud/cluster/production system is
 * contacted or modified, and secret values are always redacted.
 * Absent data is NOT_ASSESSED / POTENTIAL, never a confirmed
 * failure. Database-specific compose/Kubernetes findings stay
 * with Phase 54 DBCFG rules; this engine covers generic
 * infrastructure and cross-references instead of double-counting
 * identical findings in one scan. */

export const INFRA_ANALYZER_VERSION = "2.0.0";
export const INFRA_LIMITATIONS: string[] = [
  "Offline static analysis of supplied files only: no cloud/cluster connection, no deployment, no container or image execution, no image pulls.",
  "Parsers are bounded subsets: YAML with bounded alias expansion, HCL literal/variable/local expression subset (unknown expressions are NOT_ASSESSED, never guessed), Helm templates are not rendered, Bicep is a resource/property subset, CDK/Pulumi are construct-pattern checks in program text (not program execution or full AST).",
  "Absence of a control in a partial file is POTENTIAL/OBSERVATION, not proof the control is missing in the deployed environment.",
  "Vulnerability correlation uses only imported intel with exact component+version matches; shipped intel is empty and no CVE is invented. Signature/provenance checks report presence of supplied metadata only — no cryptographic signature verification is claimed.",
  "Secret values are redacted in every finding and report; raw configuration text is not persisted.",
  "CIS/NIST/OWASP references are orientation mappings, not certification or compliance validation.",
];

const IL = (bn: string, en: string): LocalizedText => ({ bn, en });
type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string => (typeof v === "string" ? v : "");
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const asList = (v: unknown): unknown[] =>
  v === undefined || v === null ? [] : Array.isArray(v) ? v : [v];

export interface InfraRule {
  id: string; category: string; severity: Severity; cwe: string;
  name: LocalizedText; explanation: LocalizedText;
  remediation: LocalizedText; framework: string[]; version: string;
}

type RuleTuple = [string, string, Severity, string, string, string,
  string, string, string];
const FW: Record<string, string[]> = {
  docker: ["CIS Docker Benchmark", "NIST SP 800-190"],
  compose: ["CIS Docker Benchmark", "NIST SP 800-190"],
  kubernetes: ["OWASP Kubernetes Top 10", "CIS Kubernetes Benchmark"],
  iac: ["CIS Benchmarks", "OWASP IaC Security"],
  cicd: ["OWASP CI/CD Top 10"],
  iam: ["CIS AWS Foundations Benchmark", "MITRE ATT&CK Cloud T1078"],
  image: ["NIST SP 800-190", "SLSA"],
};
const RULE_TUPLES: RuleTuple[] = [
  // ---- Docker / Compose gaps (INFRA-DKR-2xx) ----
  ["INFRA-DKR-201", "docker", "MEDIUM", "CWE-200", "No .dockerignore beside Dockerfile",
    "Without .dockerignore the whole build context (possibly .env/.git) is sent to the builder and can be copied into the image.",
    "Add a .dockerignore excluding .env, .git, keys and build artifacts.",
    "Dockerfile-এর পাশে .dockerignore নেই — পুরো context builder-এ যায়, .env/.git image-এ ঢুকতে পারে।",
    ".env, .git, key বাদ দিয়ে .dockerignore যোগ করুন।"],
  ["INFRA-DKR-202", "docker", "MEDIUM", "CWE-200", ".dockerignore does not exclude secrets/VCS",
    "The supplied .dockerignore does not exclude .env and/or .git, so secrets and history can enter the build context.",
    "Add .env*, .git and key files to .dockerignore.",
    ".dockerignore-এ .env/.git বাদ দেওয়া নেই — secret ও history context-এ যেতে পারে।",
    ".dockerignore-এ .env*, .git ও key file যোগ করুন।"],
  ["INFRA-DKR-203", "docker", "MEDIUM", "CWE-200", "COPY copies the whole build context",
    "COPY . . sweeps everything in the context into the image, including files never meant to ship.",
    "Copy only the paths the image needs, and keep a strict .dockerignore.",
    "COPY . . পুরো context image-এ তুলে নেয় — অপ্রয়োজনীয় ফাইলও যায়।",
    "শুধু প্রয়োজনীয় path copy করুন, কঠোর .dockerignore রাখুন।"],
  ["INFRA-DKR-204", "docker", "HIGH", "CWE-798", "Sensitive file copied into image",
    "A secret-bearing file (.env, private key, credentials) is copied into an image layer, readable by anyone with the image.",
    "Remove it from the image, rotate the secret, inject at runtime via secret mounts.",
    "Secret-সহ ফাইল (.env/key) image layer-এ copy হচ্ছে — image পেলেই পড়া যায়।",
    "Image থেকে সরান, secret rotate করুন, runtime-এ secret mount দিন।"],
  ["INFRA-DKR-205", "docker", "INFO", "CWE-1104", "apt-get install unpinned / lists not cleaned",
    "Unpinned apt packages make builds non-reproducible; leftover package lists bloat the image (observation).",
    "Pin package versions where practical and remove /var/lib/apt/lists in the same layer.",
    "apt package pin করা নেই / list পরিষ্কার হয়নি — build reproducible নয় (পর্যবেক্ষণ)।",
    "সম্ভব হলে version pin করুন, একই layer-এ apt list মুছুন।"],
  ["INFRA-DKR-206", "docker", "MEDIUM", "CWE-1104", "pip install unpinned or insecure index",
    "Unpinned pip installs (or --trusted-host / http index) can pull unexpected or tampered packages into the image.",
    "Pin versions with hashes (requirements + --require-hashes); use https indexes only.",
    "pip install pin করা নেই অথবা insecure index — অপ্রত্যাশিত package ঢুকতে পারে।",
    "Hashসহ version pin করুন; শুধু https index ব্যবহার করুন।"],
  ["INFRA-DKR-207", "docker", "HIGH", "CWE-295", "TLS verification disabled in build download",
    "curl -k / wget --no-check-certificate in a build step accepts any certificate, enabling MITM package substitution.",
    "Remove -k/--no-check-certificate; fix the CA chain instead.",
    "Build-এ curl -k/wget --no-check-certificate — যেকোনো certificate গ্রহণ হয়, MITM সম্ভব।",
    "-k বাদ দিন; CA chain ঠিক করুন।"],
  ["INFRA-DKR-208", "docker", "HIGH", "CWE-250", "setuid/setgid bit set in image",
    "chmod +s / u+s creates a setuid binary — a classic container privilege-escalation path.",
    "Remove the setuid bit; grant specific capabilities only if unavoidable.",
    "chmod +s setuid binary তৈরি করে — privilege বাড়ানোর পথ।",
    "Setuid bit বাদ দিন; অপরিহার্য হলে নির্দিষ্ট capability দিন।"],
  ["INFRA-DKR-209", "docker", "HIGH", "CWE-295", "TLS verification disabled via environment",
    "NODE_TLS_REJECT_UNAUTHORIZED=0 / PYTHONHTTPSVERIFY=0 / GIT_SSL_NO_VERIFY disables TLS verification for the whole process.",
    "Remove the variable and fix certificate trust properly.",
    "Environment দিয়ে TLS verification বন্ধ — পুরো process অনিরাপদ।",
    "Variable বাদ দিয়ে certificate trust ঠিক করুন।"],
  ["INFRA-DKR-210", "docker", "LOW", "CWE-434", "ADD auto-extracts a local archive",
    "ADD of a local tarball auto-extracts it; unexpected entries (absolute paths, links) can land outside the target.",
    "Prefer COPY plus explicit, verified extraction.",
    "ADD local tarball নিজে extract করে — অপ্রত্যাশিত entry বাইরে যেতে পারে।",
    "COPY ও যাচাইসহ explicit extraction ব্যবহার করুন।"],
  ["INFRA-DKR-211", "compose", "MEDIUM", "CWE-798", "env_file loads a secret-bearing file",
    "env_file points at a .env-style file; if that file is committed or shared, every secret in it leaks.",
    "Keep env files out of version control; prefer Docker secrets / a secret manager.",
    "env_file .env ফাইলের দিকে — ফাইল ফাঁস হলে সব secret ফাঁস।",
    "Env file version control-এর বাইরে রাখুন; Docker secrets ব্যবহার করুন।"],
  ["INFRA-DKR-212", "compose", "HIGH", "CWE-798", "Compose secret defined inline",
    "A compose secret is defined with inline content/environment instead of an external source, so the value lives in the file.",
    "Use external: true secrets or a secret manager; rotate the exposed value.",
    "Compose secret inline দেওয়া — মান ফাইলেই থাকে।",
    "External secret বা secret manager ব্যবহার করুন; rotate করুন।"],
  ["INFRA-DKR-213", "compose", "INFO", "CWE-770", "No resource limits on service",
    "No deploy.resources limits / mem_limit / cpus: one service can exhaust host CPU/memory (observation).",
    "Set CPU and memory limits appropriate to the service.",
    "Service-এ resource limit নেই — host-এর CPU/memory শেষ করে ফেলতে পারে (পর্যবেক্ষণ)।",
    "CPU ও memory limit দিন।"],
  ["INFRA-DKR-214", "compose", "HIGH", "CWE-798", "Secret passed as build arg",
    "Build args are recorded in image history/metadata; a secret passed this way is recoverable from the image.",
    "Use BuildKit secret mounts (--mount=type=secret); rotate the value.",
    "Build arg image history-তে থাকে — secret উদ্ধার করা যায়।",
    "BuildKit secret mount ব্যবহার করুন; rotate করুন।"],
  ["INFRA-DKR-215", "compose", "MEDIUM", "CWE-1104", "Remote build context not pinned",
    "Building from a remote git context without a pinned ref builds whatever the branch contains today.",
    "Pin the context to a commit SHA (#<sha>) or vendor the source.",
    "Remote git context pin করা নেই — branch-এ যা আছে তাই build হবে।",
    "Commit SHA দিয়ে pin করুন অথবা source নিজের কাছে রাখুন।"],
  ["INFRA-DKR-216", "compose", "HIGH", "CWE-732", "Sensitive host path mounted read-write",
    "A sensitive host path (home, .ssh, /var/run, /usr) is mounted read-write into the container.",
    "Mount read-only, or mount only the specific directory needed.",
    "সংবেদনশীল host path read-write mount করা।",
    "Read-only mount করুন, অথবা শুধু প্রয়োজনীয় directory দিন।"],
  ["INFRA-DKR-217", "compose", "MEDIUM", "CWE-668", "Network namespace shared with another container",
    "network_mode service:/container: shares another container's network namespace, bypassing network isolation.",
    "Use a dedicated bridge network and explicit ports.",
    "অন্য container-এর network namespace ভাগ করা — isolation ভাঙে।",
    "আলাদা bridge network ও নির্দিষ্ট port ব্যবহার করুন।"],
  ["INFRA-DKR-218", "compose", "HIGH", "CWE-250", "Unsafe sysctl set on container",
    "Sysctls such as net.ipv4.ip_forward or kernel.* change host-level networking/kernel behaviour from a container.",
    "Remove the sysctl or set it on the host deliberately, not per-container.",
    "net.ipv4.ip_forward/kernel sysctl container থেকে host আচরণ বদলায়।",
    "Sysctl বাদ দিন, অথবা host-এ সচেতনভাবে set করুন।"],
  ["INFRA-DKR-219", "compose", "LOW", "CWE-732", "Root filesystem writable",
    "read_only is not set, so the container root filesystem is writable (observation).",
    "Set read_only: true and add tmpfs for paths that must be writable.",
    "read_only নেই — root filesystem লেখা যায় (পর্যবেক্ষণ)।",
    "read_only: true করুন, লেখার জায়গায় tmpfs দিন।"],
  ["INFRA-DKR-220", "compose", "LOW", "CWE-250", "Capabilities not dropped",
    "cap_drop: [ALL] is absent, so the default capability set remains (observation).",
    "Add cap_drop: [ALL] and cap_add only what is required.",
    "cap_drop: [ALL] নেই — default capability রয়ে গেছে (পর্যবেক্ষণ)।",
    "cap_drop: [ALL] দিয়ে শুধু প্রয়োজনীয় capability ফেরত দিন।"],
  // ---- Kubernetes gaps (INFRA-K8S-3xx) ----
  ["INFRA-K8S-301", "kubernetes", "LOW", "CWE-250", "Capabilities not dropped (drop: ALL absent)",
    "Without capabilities.drop: [ALL] the default Linux capability set remains available to the container.",
    "Drop ALL capabilities and add back only what is required.",
    "capabilities.drop: [ALL] নেই — default capability রয়ে গেছে।",
    "ALL drop করে শুধু প্রয়োজনীয় capability ফেরত দিন।"],
  ["INFRA-K8S-302", "kubernetes", "MEDIUM", "CWE-250", "Default ServiceAccount token automounted",
    "No serviceAccountName is set and automount is not disabled, so the default ServiceAccount token is mounted into the pod.",
    "Set automountServiceAccountToken: false or use a dedicated least-privilege ServiceAccount.",
    "ServiceAccount নির্দিষ্ট নেই, automount বন্ধ নয় — default token pod-এ যাচ্ছে।",
    "automountServiceAccountToken: false করুন অথবা আলাদা সীমিত ServiceAccount দিন।"],
  ["INFRA-K8S-303", "kubernetes", "LOW", "CWE-668", "Workload in default namespace",
    "The workload has no namespace (default), mixing it with everything else and weakening policy boundaries (observation).",
    "Deploy into a dedicated namespace with its own policies.",
    "Workload default namespace-এ — policy সীমানা দুর্বল (পর্যবেক্ষণ)।",
    "আলাদা namespace-এ deploy করুন।"],
  ["INFRA-K8S-304", "kubernetes", "MEDIUM", "CWE-250", "Explicit default ServiceAccount",
    "serviceAccountName: default usually accumulates broad bindings over time and is shared by many pods.",
    "Create a dedicated ServiceAccount with only the permissions needed.",
    "serviceAccountName: default — অনেক pod ভাগ করে, binding জমে যায়।",
    "আলাদা সীমিত ServiceAccount তৈরি করুন।"],
  ["INFRA-K8S-305", "kubernetes", "LOW", "CWE-1104", "imagePullPolicy with mutable image",
    "imagePullPolicy IfNotPresent/Never with a non-digest image can run stale or node-cached content that differs from the registry.",
    "Pin by digest, or use imagePullPolicy: Always with a versioned tag.",
    "Digest ছাড়া image-এ IfNotPresent/Never — পুরনো cached content চলতে পারে।",
    "Digest pin করুন, অথবা versioned tag-এর সঙ্গে Always ব্যবহার করুন।"],
  ["INFRA-K8S-306", "kubernetes", "LOW", "CWE-770", "No resource requests",
    "Without cpu/memory requests the scheduler cannot place the pod safely and noisy neighbours can starve it.",
    "Set realistic cpu/memory requests (and limits).",
    "Resource request নেই — scheduler নিরাপদে বসাতে পারে না।",
    "বাস্তবসম্মত cpu/memory request (ও limit) দিন।"],
  ["INFRA-K8S-307", "kubernetes", "INFO", "CWE-754", "No liveness/readiness probes",
    "No probes are declared, so Kubernetes cannot detect a hung or unready container (observation).",
    "Add readiness and liveness probes appropriate to the app.",
    "Probe নেই — আটকে যাওয়া container ধরা যাবে না (পর্যবেক্ষণ)।",
    "Readiness ও liveness probe যোগ করুন।"],
  ["INFRA-K8S-308", "kubernetes", "MEDIUM", "CWE-668", "Ingress wildcard host",
    "A wildcard Ingress host (*.example.com) routes every subdomain to this service, including ones meant for other apps.",
    "List explicit hostnames.",
    "Wildcard Ingress host — সব subdomain এই service-এ আসে।",
    "নির্দিষ্ট hostname তালিকা দিন।"],
  ["INFRA-K8S-309", "kubernetes", "MEDIUM", "CWE-668", "Ingress catch-all rule (no host)",
    "An Ingress rule without a host matches any Host header reaching the controller.",
    "Set an explicit host on every rule.",
    "Host ছাড়া Ingress rule — যেকোনো Host header মিলে যায়।",
    "প্রতিটি rule-এ নির্দিষ্ট host দিন।"],
  ["INFRA-K8S-310", "kubernetes", "HIGH", "CWE-798", "Secret-like value in ConfigMap",
    "ConfigMaps are not secret storage: a password/token-like key with a literal value is readable by anyone with ConfigMap access.",
    "Move it to a Secret (ideally external) and rotate the value.",
    "ConfigMap-এ password/token-এর মান — ConfigMap পড়তে পারলেই ফাঁস।",
    "Secret-এ (ভালো হয় external) সরান ও rotate করুন।"],
  ["INFRA-K8S-311", "kubernetes", "MEDIUM", "CWE-250", "Pod Security admission not enforced / privileged",
    "The Namespace does not enforce a Pod Security Standard (or enforces privileged), so privileged pods are admitted.",
    "Label the namespace pod-security.kubernetes.io/enforce: restricted (or baseline).",
    "Namespace-এ Pod Security enforce নেই / privileged — privileged pod ঢুকতে পারে।",
    "Namespace-এ enforce: restricted (বা baseline) label দিন।"],
  ["INFRA-K8S-312", "kubernetes", "HIGH", "CWE-250", "Seccomp profile Unconfined",
    "seccompProfile type Unconfined disables syscall filtering entirely.",
    "Use RuntimeDefault (or a Localhost profile).",
    "Seccomp Unconfined — syscall filtering পুরো বন্ধ।",
    "RuntimeDefault (বা Localhost profile) ব্যবহার করুন।"],
  ["INFRA-K8S-313", "kubernetes", "MEDIUM", "CWE-668", "hostAliases override name resolution",
    "hostAliases injects static /etc/hosts entries, which can redirect traffic (including to internal names) from inside the pod.",
    "Remove hostAliases; use real DNS records.",
    "hostAliases pod-এর ভিতরে নামের গন্তব্য বদলে দেয় — traffic ঘুরিয়ে দিতে পারে।",
    "hostAliases বাদ দিন; আসল DNS ব্যবহার করুন।"],
  ["INFRA-K8S-314", "kubernetes", "HIGH", "CWE-250", "shareProcessNamespace enabled",
    "Containers in the pod can see and signal each other's processes, weakening isolation between them.",
    "Disable shareProcessNamespace unless debugging requires it.",
    "shareProcessNamespace — container-গুলো একে অপরের process দেখতে/মারতে পারে।",
    "Debug ছাড়া shareProcessNamespace বন্ধ রাখুন।"],
  ["INFRA-K8S-315", "kubernetes", "MEDIUM", "CWE-668", "hostPort binds node port directly",
    "hostPort exposes the container on the node's network interface, bypassing Service/Ingress controls.",
    "Remove hostPort; expose via Service/Ingress.",
    "hostPort node-এর interface-এ সরাসরি খোলে — Service/Ingress নিয়ন্ত্রণ এড়ায়।",
    "hostPort বাদ দিয়ে Service/Ingress দিয়ে প্রকাশ করুন।"],
  ["INFRA-K8S-316", "kubernetes", "MEDIUM", "CWE-613", "Projected ServiceAccount token long-lived",
    "A projected token with expirationSeconds over a day stays valid long after a pod compromise.",
    "Keep token lifetime short (<= 3600s) and audience-scoped.",
    "Projected token-এর মেয়াদ এক দিনের বেশি — ফাঁস হলে অনেকক্ষণ কাজ করে।",
    "মেয়াদ ছোট (<= 3600s) ও audience-সীমিত রাখুন।"],
  ["INFRA-K8S-317", "kubernetes", "HIGH", "CWE-250", "Unsafe sysctl in pod securityContext",
    "Unsafe sysctls (kernel.*, net.ipv4.ip_forward, fs.mqueue.*) change node-level behaviour and usually require privileged admission.",
    "Remove unsafe sysctls or allow-list them deliberately per node pool.",
    "Unsafe sysctl (kernel.*/ip_forward) node-এর আচরণ বদলায়।",
    "Unsafe sysctl বাদ দিন, অথবা node pool অনুযায়ী সচেতনভাবে allow করুন।"],
  ["INFRA-K8S-318", "kubernetes", "LOW", "CWE-668", "ExternalName service points outside cluster",
    "ExternalName services CNAME to an external host; a typo or takeover of that name redirects in-cluster traffic (observation).",
    "Verify the external name ownership and prefer explicit egress policy.",
    "ExternalName service বাইরের host-এ CNAME করে — নাম দখল হলে traffic ঘুরে যাবে (পর্যবেক্ষণ)।",
    "বাইরের নামের মালিকানা যাচাই করুন, egress policy রাখুন।"],
  // ---- Terraform / IaC gaps (INFRA-IAC-4xx) ----
  ["INFRA-IAC-401", "iac", "MEDIUM", "CWE-1104", "Module source not pinned",
    "A module from git/registry without a pinned ref/version builds whatever is current at init time.",
    "Pin module version (registry) or ?ref=<commit SHA> (git).",
    "Module source pin করা নেই — init-এর সময় যা আছে তাই আসবে।",
    "Module version বা ?ref=<commit SHA> pin করুন।"],
  ["INFRA-IAC-402", "iac", "MEDIUM", "CWE-311", "Remote backend not encrypted / not locked",
    "The S3 backend does not declare encrypt = true and/or state locking, risking plaintext state (which contains secrets) and concurrent corruption.",
    "Set encrypt = true and enable state locking (use_lockfile / DynamoDB).",
    "S3 backend-এ encrypt/locking ঘোষণা নেই — state-এ secret plaintext থাকতে পারে।",
    "encrypt = true ও state locking চালু করুন।"],
  ["INFRA-IAC-403", "iac", "CRITICAL", "CWE-798", "Provider hardcoded cloud credentials",
    "access_key/secret_key written in the provider block end up in version control and state.",
    "Use environment/role credentials; rotate the exposed keys.",
    "Provider block-এ access_key/secret_key লেখা — version control ও state-এ যায়।",
    "Environment/role credential ব্যবহার করুন; key rotate করুন।"],
  ["INFRA-IAC-404", "iac", "HIGH", "CWE-732", "S3 bucket without full public access block",
    "An aws_s3_bucket in this file has no aws_s3_bucket_public_access_block with all four settings true (or the block disables one).",
    "Add a public access block with block_public_acls/policy and ignore/restrict all true.",
    "S3 bucket-এর পূর্ণ public access block নেই (বা একটি বন্ধ)।",
    "চারটি setting-ই true করে public access block যোগ করুন।"],
  ["INFRA-IAC-405", "iac", "HIGH", "CWE-732", "IAM policy wildcard in Terraform",
    "An IAM policy document in Terraform grants Action * and/or Resource * beyond a narrow scope.",
    "Scope actions and resources to what the workload needs.",
    "Terraform-এর IAM policy-তে Action/Resource wildcard।",
    "Action ও resource প্রয়োজন অনুযায়ী সীমিত করুন।"],
  ["INFRA-IAC-406", "iac", "CRITICAL", "CWE-732", "AdministratorAccess policy attached",
    "Attaching AdministratorAccess gives full account control to the role/user.",
    "Attach a least-privilege policy instead.",
    "AdministratorAccess attach করা — পুরো account-এর নিয়ন্ত্রণ।",
    "Least-privilege policy attach করুন।"],
  ["INFRA-IAC-407", "iac", "MEDIUM", "CWE-778", "RDS backups disabled / final snapshot skipped",
    "backup_retention_period = 0 or skip_final_snapshot = true removes recovery points for the database (observation).",
    "Keep automated backups and a final snapshot for production data.",
    "RDS backup বন্ধ / final snapshot skip — recovery point থাকে না (পর্যবেক্ষণ)।",
    "Automated backup ও final snapshot রাখুন।"],
  ["INFRA-IAC-408", "iac", "MEDIUM", "CWE-311", "EBS volume encryption not declared",
    "An EBS volume / block device does not declare encrypted = true, so it may be created unencrypted depending on account defaults.",
    "Set encrypted = true (and a KMS key where required).",
    "EBS volume-এ encrypted ঘোষণা নেই — account default অনুযায়ী unencrypted হতে পারে।",
    "encrypted = true করুন।"],
  ["INFRA-IAC-409", "iac", "MEDIUM", "CWE-311", "KMS key rotation not enabled",
    "aws_kms_key without enable_key_rotation = true keeps the same key material indefinitely.",
    "Enable automatic key rotation.",
    "KMS key rotation চালু নেই — একই key material অনির্দিষ্টকাল থাকে।",
    "Automatic key rotation চালু করুন।"],
  ["INFRA-IAC-410", "iac", "MEDIUM", "CWE-778", "CloudTrail validation / multi-region off",
    "Log file validation or multi-region trail is disabled, weakening tamper evidence and coverage (observation).",
    "Enable log file validation and a multi-region trail.",
    "CloudTrail validation/multi-region বন্ধ — tamper প্রমাণ দুর্বল (পর্যবেক্ষণ)।",
    "Log file validation ও multi-region trail চালু করুন।"],
  ["INFRA-IAC-411", "iac", "HIGH", "CWE-732", "Azure storage public access / old TLS",
    "allow_blob_public_access = true or min_tls_version below TLS1_2 exposes storage data / weak transport.",
    "Disable blob public access and require TLS1_2 or higher.",
    "Azure storage-এ public access চালু অথবা পুরনো TLS।",
    "Blob public access বন্ধ করুন, TLS1_2+ বাধ্যতামূলক করুন।"],
  ["INFRA-IAC-412", "iac", "CRITICAL", "CWE-284", "Azure NSG sensitive port open to internet",
    "An NSG rule allows a sensitive management/database port from * / Internet.",
    "Restrict source_address_prefix to known admin ranges.",
    "Azure NSG-তে সংবেদনশীল port সারা internet-এর জন্য খোলা।",
    "Source prefix পরিচিত admin range-এ সীমিত করুন।"],
  ["INFRA-IAC-413", "iac", "HIGH", "CWE-732", "GCP bucket public / non-uniform access",
    "allUsers/allAuthenticatedUsers membership or uniform_bucket_level_access = false makes bucket ACLs easy to mis-set public.",
    "Remove public members and enable uniform bucket-level access.",
    "GCP bucket-এ allUsers সদস্য অথবা uniform access বন্ধ।",
    "Public member বাদ দিন, uniform bucket-level access চালু করুন।"],
  ["INFRA-IAC-414", "iac", "CRITICAL", "CWE-284", "GCP firewall sensitive port open to internet",
    "A firewall rule allows a sensitive port from 0.0.0.0/0.",
    "Restrict source_ranges to known ranges; use IAP for admin access.",
    "GCP firewall-এ সংবেদনশীল port 0.0.0.0/0 থেকে খোলা।",
    "Source range সীমিত করুন; admin access-এ IAP ব্যবহার করুন।"],
  ["INFRA-IAC-415", "iac", "HIGH", "CWE-319", "Cloud SQL public IP / SSL not required",
    "ipv4_enabled = true exposes Cloud SQL publicly; require_ssl = false allows plaintext connections.",
    "Use private IP only and require SSL.",
    "Cloud SQL public IP চালু অথবা SSL বাধ্যতামূলক নয়।",
    "শুধু private IP ব্যবহার করুন, SSL বাধ্যতামূলক করুন।"],
  ["INFRA-IAC-416", "iac", "HIGH", "CWE-798", "Secret variable has literal default",
    "A password/secret variable with a literal default ships the secret in code and state.",
    "Remove the default; supply via environment/secret manager and mark sensitive.",
    "Secret variable-এর literal default — secret code ও state-এ থাকে।",
    "Default বাদ দিন; environment/secret manager থেকে দিন, sensitive চিহ্নিত করুন।"],
  ["INFRA-IAC-417", "iac", "HIGH", "CWE-798", "Secret literal in tfvars",
    "A .tfvars file assigns a literal password/secret value; tfvars are frequently committed by mistake.",
    "Move secrets to environment variables (TF_VAR_*) or a secret manager; rotate.",
    ".tfvars-এ সরাসরি secret — ভুল করে commit হয়ে যায় প্রায়ই।",
    "TF_VAR_* environment বা secret manager ব্যবহার করুন; rotate করুন।"],
  ["INFRA-IAC-418", "iac", "MEDIUM", "CWE-200", "Sensitive output not marked sensitive",
    "An output exposing a password/secret attribute without sensitive = true prints it in CLI logs and state outputs.",
    "Add sensitive = true to the output (or do not output it).",
    "Secret output sensitive চিহ্নিত নয় — CLI log-এ ছাপা হয়।",
    "Output-এ sensitive = true দিন (বা output-ই বাদ দিন)।"],
  ["INFRA-IAC-419", "iac", "CRITICAL", "CWE-732", "IAM policy document public principal",
    "data aws_iam_policy_document grants a public principal (*) — anyone can exercise the allowed actions.",
    "Scope principals to specific accounts/roles, with conditions.",
    "IAM policy document-এ public principal (*) — যে কেউ action করতে পারে।",
    "Principal নির্দিষ্ট account/role-এ সীমিত করুন।"],
  ["INFRA-IAC-420", "iac", "HIGH", "CWE-798", "Secret literal in locals",
    "A password/secret-like local value is written literally in configuration and lands in state.",
    "Read it from a secret manager / sensitive variable without a default; rotate.",
    "Locals-এ সরাসরি secret — state-এ যায়।",
    "Secret manager/sensitive variable থেকে নিন; rotate করুন।"],
  ["INFRA-IAC-421", "iac", "HIGH", "CWE-732", "CloudFormation S3 public access block missing/off",
    "An AWS::S3::Bucket without a full PublicAccessBlockConfiguration can be made public by ACL/policy mistakes.",
    "Add PublicAccessBlockConfiguration with all four settings true.",
    "CloudFormation S3 bucket-এ পূর্ণ PublicAccessBlock নেই।",
    "চারটি setting true করে PublicAccessBlockConfiguration যোগ করুন।"],
  ["INFRA-IAC-422", "iac", "HIGH", "CWE-284", "CloudFormation IPv6 ingress open to internet",
    "CidrIpv6 ::/0 opens the security group to the whole IPv6 internet (ports decide severity).",
    "Restrict CidrIpv6 to known ranges.",
    "CidrIpv6 ::/0 — পুরো IPv6 internet-এর জন্য খোলা।",
    "CidrIpv6 পরিচিত range-এ সীমিত করুন।"],
  ["INFRA-IAC-423", "iac", "MEDIUM", "CWE-778", "CloudFormation RDS backup retention zero",
    "BackupRetentionPeriod: 0 disables automated RDS backups (observation).",
    "Set a retention period appropriate for the data.",
    "BackupRetentionPeriod: 0 — automated backup বন্ধ (পর্যবেক্ষণ)।",
    "উপযুক্ত retention period দিন।"],
  ["INFRA-IAC-424", "iac", "HIGH", "CWE-798", "Lambda environment secret literal",
    "A Lambda Environment variable with a secret-like name holds a literal value visible in the template and console.",
    "Use Secrets Manager / SSM SecureString references; rotate.",
    "Lambda environment-এ secret-এর literal মান — template ও console-এ দেখা যায়।",
    "Secrets Manager/SSM reference ব্যবহার করুন; rotate করুন।"],
  ["INFRA-IAC-425", "iac", "MEDIUM", "CWE-311", "CloudFormation EBS volume not encrypted",
    "AWS::EC2::Volume without Encrypted: true may be created unencrypted.",
    "Set Encrypted: true (with a KMS key where required).",
    "CloudFormation EBS volume-এ Encrypted: true নেই।",
    "Encrypted: true করুন।"],
  ["INFRA-IAC-431", "iac", "HIGH", "CWE-732", "Bicep storage public access / old TLS",
    "allowBlobPublicAccess: true or minimumTlsVersion below TLS1_2 in Bicep exposes storage / weak transport.",
    "Set allowBlobPublicAccess: false and minimumTlsVersion: 'TLS1_2'.",
    "Bicep storage-এ public access চালু অথবা পুরনো TLS।",
    "allowBlobPublicAccess: false ও minimumTlsVersion: 'TLS1_2' করুন।"],
  ["INFRA-IAC-432", "iac", "CRITICAL", "CWE-284", "Bicep NSG sensitive port open",
    "A Bicep NSG rule allows a sensitive port from * / Internet.",
    "Restrict sourceAddressPrefix to known admin ranges.",
    "Bicep NSG-তে সংবেদনশীল port সবার জন্য খোলা।",
    "Source prefix পরিচিত admin range-এ সীমিত করুন।"],
  ["INFRA-IAC-433", "iac", "HIGH", "CWE-284", "Bicep SQL firewall open to internet",
    "A SQL firewall rule spanning 0.0.0.0–255.255.255.255 allows any internet address (0.0.0.0–0.0.0.0 alone means Azure services).",
    "Restrict the firewall range to known addresses.",
    "SQL firewall পুরো internet range খুলে দিয়েছে।",
    "Firewall range পরিচিত address-এ সীমিত করুন।"],
  ["INFRA-IAC-434", "iac", "MEDIUM", "CWE-311", "Bicep Key Vault purge protection off/absent",
    "Without enablePurgeProtection, a deleted vault/secrets can be permanently purged immediately (observation).",
    "Set enablePurgeProtection: true and soft-delete retention.",
    "Key Vault purge protection নেই — মুছলেই স্থায়ীভাবে শেষ (পর্যবেক্ষণ)।",
    "enablePurgeProtection: true ও soft-delete retention দিন।"],
  ["INFRA-IAC-435", "iac", "HIGH", "CWE-798", "Bicep secret parameter literal default",
    "A password/secret parameter with a literal default (or without @secure()) ships the secret in the template.",
    "Use @secure() with no default, supplied from Key Vault at deploy time; rotate.",
    "Bicep secret parameter-এর literal default / @secure() নেই।",
    "@secure() দিয়ে default ছাড়া Key Vault থেকে দিন; rotate করুন।"],
  ["INFRA-IAC-441", "iac", "HIGH", "CWE-732", "CDK bucket public read access",
    "aws-cdk-lib Bucket with publicReadAccess: true (or BlockPublicAccess disabled) exposes objects publicly.",
    "Remove publicReadAccess; keep BlockPublicAccess.BLOCK_ALL.",
    "CDK Bucket-এ publicReadAccess: true — object সবার জন্য খোলা।",
    "publicReadAccess বাদ দিন; BlockPublicAccess.BLOCK_ALL রাখুন।"],
  ["INFRA-IAC-442", "iac", "CRITICAL", "CWE-284", "CDK security group anyIpv4 sensitive port",
    "addIngressRule(Peer.anyIpv4(), Port.tcp(<sensitive>)) opens a management/database port to the internet.",
    "Restrict the peer to known admin CIDRs.",
    "CDK-তে anyIpv4 দিয়ে সংবেদনশীল port খোলা।",
    "Peer পরিচিত admin CIDR-এ সীমিত করুন।"],
  ["INFRA-IAC-443", "iac", "HIGH", "CWE-732", "Pulumi bucket public ACL",
    "A Pulumi S3 bucket with acl public-read/public-read-write exposes objects publicly.",
    "Use a private ACL and a public access block.",
    "Pulumi S3 bucket-এর acl public — object সবার জন্য খোলা।",
    "Private ACL ও public access block ব্যবহার করুন।"],
  ["INFRA-IAC-444", "iac", "HIGH", "CWE-798", "CDK/Pulumi function env secret literal",
    "A Lambda/function environment variable with a secret-like name is assigned a literal string in program code.",
    "Reference Secrets Manager/SSM; rotate the exposed value.",
    "Function environment-এ secret-এর literal মান code-এ লেখা।",
    "Secrets Manager/SSM reference দিন; rotate করুন।"],
  ["INFRA-IAC-451", "iac", "HIGH", "CWE-78", "Ansible become + shell with variable",
    "A privileged (become) shell/command task interpolating variables runs unvalidated input as root.",
    "Use dedicated modules and quote/validate variables; avoid shell as root.",
    "Become (root) shell task-এ variable — যাচাই ছাড়া input root হিসেবে চলে।",
    "Dedicated module ব্যবহার করুন, variable quote/validate করুন।"],
  ["INFRA-IAC-452", "iac", "MEDIUM", "CWE-494", "Ansible get_url without checksum",
    "get_url downloads without a checksum, so a tampered/mirrored file is installed as-is.",
    "Add checksum: sha256:<digest> from a trusted source.",
    "get_url-এ checksum নেই — বদলানো file যেমন আছে তেমনই বসবে।",
    "বিশ্বস্ত উৎস থেকে checksum: sha256:<digest> যোগ করুন।"],
  ["INFRA-IAC-453", "iac", "HIGH", "CWE-732", "Ansible copy mode world-writable",
    "copy/template with mode 0777/0666 makes the deployed file writable by every local user.",
    "Use the least mode required (e.g. 0644/0600 for secrets).",
    "Ansible copy mode 0777/0666 — সব local user লিখতে পারে।",
    "সবচেয়ে কম প্রয়োজনীয় mode দিন (secret হলে 0600)।"],
  ["INFRA-IAC-454", "iac", "MEDIUM", "CWE-754", "Ansible ignore_errors on security task",
    "ignore_errors on a user/firewall/SELinux-style task silently leaves the host unhardened when it fails.",
    "Remove ignore_errors or fail the play on security tasks.",
    "Security task-এ ignore_errors — ব্যর্থ হলেও host অরক্ষিত থেকে যায় নীরবে।",
    "ignore_errors বাদ দিন, security task ব্যর্থ হলে play থামান।"],
  ["INFRA-IAC-455", "iac", "HIGH", "CWE-494", "Ansible unauthenticated packages allowed",
    "allow_unauthenticated / force options install packages without signature verification.",
    "Remove the option and fix repository signing keys.",
    "allow_unauthenticated — signature যাচাই ছাড়া package বসে।",
    "Option বাদ দিয়ে repository signing key ঠিক করুন।"],
  ["INFRA-IAC-456", "iac", "HIGH", "CWE-732", "Ansible file mode world-writable",
    "file/template tasks setting mode 0777/0666 (especially with recurse) expose files/directories to every local user.",
    "Use least-privilege modes; never recurse world-writable.",
    "Ansible file mode 0777/0666 — সব local user-এর জন্য খোলা।",
    "Least-privilege mode দিন; recurse world-writable কখনো নয়।"],
  ["INFRA-IAC-461", "iac", "CRITICAL", "CWE-250", "Helm template hardcodes privileged/host access",
    "A chart template literally sets privileged/hostNetwork/hostPath or an unpinned :latest image, regardless of values.",
    "Remove the hardcoded setting; make it values-driven with secure defaults.",
    "Helm template-এ সরাসরি privileged/hostNetwork/hostPath বা :latest লেখা।",
    "Hardcode বাদ দিয়ে নিরাপদ defaultসহ values-driven করুন।"],
  ["INFRA-IAC-462", "iac", "LOW", "CWE-250", "Helm values securityContext empty/absent",
    "values.yaml securityContext is empty or absent while templates reference it, so pods may run with image defaults (often root).",
    "Provide runAsNonRoot, drop ALL capabilities, seccomp RuntimeDefault defaults.",
    "Values-এ securityContext খালি/নেই — pod image default-এ (প্রায়ই root) চলতে পারে।",
    "runAsNonRoot, drop ALL, seccomp RuntimeDefault default দিন।"],
  ["INFRA-IAC-463", "iac", "MEDIUM", "CWE-1104", "Helm chart dependency not pinned",
    "A Chart.yaml dependency uses a floating version (*, >=) or an unpinned git/file source.",
    "Pin exact chart versions and verify provenance.",
    "Chart dependency-র version floating (*, >=) বা unpinned source।",
    "নির্দিষ্ট chart version pin করুন।"],
  ["INFRA-IAC-464", "iac", "MEDIUM", "CWE-668", "Helm values expose LoadBalancer service",
    "service.type: LoadBalancer in values publishes the service externally by default.",
    "Default to ClusterIP; expose deliberately via Ingress with TLS.",
    "Values-এ service LoadBalancer — default-এই বাইরে প্রকাশিত।",
    "Default ClusterIP রাখুন; TLSসহ Ingress দিয়ে প্রকাশ করুন।"],
  ["INFRA-IAC-465", "iac", "MEDIUM", "CWE-319", "Helm ingress enabled without TLS",
    "Ingress is enabled in values but TLS is disabled/empty, so traffic may be plaintext.",
    "Enable ingress TLS with a managed certificate.",
    "Values-এ ingress চালু কিন্তু TLS বন্ধ/খালি — plaintext traffic হতে পারে।",
    "Managed certificate দিয়ে ingress TLS চালু করুন।"],
  // ---- CI/CD gaps (INFRA-CICD-5xx) ----
  ["INFRA-CICD-501", "cicd", "CRITICAL", "CWE-78", "GitHub Actions script injection",
    "Untrusted event context (${{ github.event.* }}, head_ref, inputs) interpolated directly into a run: script executes attacker-controlled text.",
    "Pass the value through an env: variable and quote it in the script.",
    "run: script-এ সরাসরি ${{ github.event.* }} — আক্রমণকারীর লেখা command হয়ে চলে।",
    "মান env: variable দিয়ে পাঠান ও quote করুন।"],
  ["INFRA-CICD-502", "cicd", "HIGH", "CWE-200", "Artifact upload includes sensitive files",
    "upload-artifact paths include .env/credentials/key files, publishing secrets to anyone with artifact access.",
    "Narrow artifact paths; never upload env/credential files.",
    "Artifact-এ .env/credential/key ফাইল উঠছে — secret প্রকাশিত হয়।",
    "Artifact path সীমিত করুন; env/credential কখনো তুলবেন না।"],
  ["INFRA-CICD-503", "cicd", "MEDIUM", "CWE-250", "Top-level id-token: write for all jobs",
    "Granting id-token: write at workflow top level lets every job mint cloud OIDC tokens, not just the deploy job.",
    "Grant id-token: write only on the job that deploys.",
    "Top-level id-token: write — সব job cloud OIDC token বানাতে পারে।",
    "শুধু deploy job-এ id-token: write দিন।"],
  ["INFRA-CICD-504", "cicd", "HIGH", "CWE-250", "Self-hosted runner on pull_request",
    "Self-hosted runners executing pull_request code can be compromised by fork PRs and persist on your infrastructure.",
    "Use ephemeral/isolated runners for PRs, or require approval for fork workflows.",
    "pull_request-এ self-hosted runner — fork PR আপনার machine দখল করতে পারে।",
    "PR-এর জন্য ephemeral/isolated runner বা approval বাধ্যতামূলক করুন।"],
  ["INFRA-CICD-505", "cicd", "MEDIUM", "CWE-200", "Reusable workflow inherits all secrets",
    "secrets: inherit passes every caller secret to the reusable workflow, far beyond what it needs.",
    "Pass only the named secrets the workflow requires.",
    "secrets: inherit — সব secret reusable workflow-তে যায়।",
    "শুধু প্রয়োজনীয় নামের secret পাঠান।"],
  ["INFRA-CICD-506", "cicd", "MEDIUM", "CWE-1104", "Job container/service image unpinned",
    "A job container or service image without a pinned version/digest changes silently between runs.",
    "Pin container/service images by version or digest.",
    "Job container/service image pin করা নেই — run-এর মধ্যে বদলে যায়।",
    "Version/digest দিয়ে image pin করুন।"],
  ["INFRA-CICD-507", "cicd", "HIGH", "CWE-250", "Job-level permissions write-all",
    "A job granting permissions: write-all gives its token full repository write access.",
    "Scope job permissions to the specific writes needed.",
    "Job-level permissions: write-all — token-এর পূর্ণ write ক্ষমতা।",
    "Job permission প্রয়োজনীয় write-এ সীমিত করুন।"],
  ["INFRA-CICD-508", "cicd", "HIGH", "CWE-295", "TLS verification disabled in CI script",
    "curl -k / wget --no-check-certificate / GIT_SSL_NO_VERIFY in CI accepts any certificate for downloads or pushes.",
    "Remove the flag and fix CA trust on the runner.",
    "CI script-এ curl -k জাতীয় flag — যেকোনো certificate গ্রহণ হয়।",
    "Flag বাদ দিয়ে runner-এর CA trust ঠিক করুন।"],
  ["INFRA-CICD-511", "cicd", "MEDIUM", "CWE-1104", "GitLab include from unpinned remote/project",
    "include: remote/project without a pinned ref executes pipeline YAML that can change at any time.",
    "Pin includes to a commit SHA / immutable ref.",
    "GitLab include remote/project pin করা নেই — pipeline YAML যেকোনো সময় বদলাতে পারে।",
    "Commit SHA দিয়ে include pin করুন।"],
  ["INFRA-CICD-512", "cicd", "MEDIUM", "CWE-1104", "GitLab service image unpinned",
    "A services: image without a pinned version/digest changes silently between pipelines.",
    "Pin service images by version or digest.",
    "GitLab services image pin করা নেই।",
    "Version/digest দিয়ে service image pin করুন।"],
  ["INFRA-CICD-513", "cicd", "HIGH", "CWE-200", "GitLab artifacts include sensitive files",
    "artifacts paths include .env/credential/key files, exposing secrets to artifact downloaders.",
    "Narrow artifact paths; never publish env/credential files.",
    "GitLab artifacts-এ .env/credential ফাইল — secret প্রকাশিত হয়।",
    "Artifact path সীমিত করুন; env/credential তুলবেন না।"],
  ["INFRA-CICD-514", "cicd", "HIGH", "CWE-494", "GitLab script pipes download into shell",
    "curl/wget piped into sh in before_script/script executes unverified code in the pipeline.",
    "Download, verify checksum, then execute — or use a pinned image.",
    "GitLab script-এ curl | sh — যাচাই ছাড়া code চলে।",
    "Checksum যাচাই করে চালান, অথবা pinned image ব্যবহার করুন।"],
  ["INFRA-CICD-515", "cicd", "MEDIUM", "CWE-754", "Security job allowed to fail",
    "allow_failure: true on a SAST/secret-detection/dependency-scanning job lets findings merge unnoticed.",
    "Remove allow_failure from security jobs or gate merges on them.",
    "Security job-এ allow_failure: true — finding থাকলেও merge হয়ে যায়।",
    "Security job থেকে allow_failure বাদ দিন।"],
  ["INFRA-CICD-521", "cicd", "HIGH", "CWE-78", "Jenkins sh interpolates build parameters",
    "sh \"...${params.X}...\" lets a parameter value break out of the intended command (Groovy string interpolation).",
    "Pass parameters via environment and single-quote the sh script.",
    "sh-তে ${params.X} interpolation — parameter মান command ভেঙে বেরোতে পারে।",
    "Parameter environment দিয়ে পাঠান, sh script single-quote করুন।"],
  ["INFRA-CICD-522", "cicd", "HIGH", "CWE-200", "Jenkins credential echoed to log",
    "Echoing a bound credential variable prints it into the build log (masking is not guaranteed for derived values).",
    "Never echo credentials; use them only in the step that needs them.",
    "Credential echo করা — build log-এ ছাপা হয়।",
    "Credential কখনো echo করবেন না।"],
  ["INFRA-CICD-523", "cicd", "HIGH", "CWE-250", "Jenkins docker agent privileged",
    "A docker agent with --privileged args gives the build near-host power on the agent machine.",
    "Remove --privileged; use rootless builders.",
    "Jenkins docker agent --privileged — build host-এর কাছাকাছি ক্ষমতা পায়।",
    "--privileged বাদ দিন; rootless builder ব্যবহার করুন।"],
  ["INFRA-CICD-524", "cicd", "MEDIUM", "CWE-319", "Jenkins git over http with credentials",
    "Checking out over http:// while supplying credentials exposes them and the code to network attackers.",
    "Use https:// or ssh with host-key verification.",
    "Credentialsসহ http:// git checkout — network-এ ফাঁস হতে পারে।",
    "https:// বা host-key যাচাইসহ ssh ব্যবহার করুন।"],
  // ---- IAM / cloud gaps (INFRA-IAM-6xx) ----
  ["INFRA-IAM-601", "iam", "HIGH", "CWE-732", "Allow with NotResource",
    "Allow + NotResource grants the actions on everything except the listed resources — easy to over-grant.",
    "Use explicit Resource lists.",
    "Allow + NotResource — তালিকার বাইরে সবকিছুতে অনুমতি, অতিরিক্ত দেওয়া সহজ।",
    "স্পষ্ট Resource তালিকা ব্যবহার করুন।"],
  ["INFRA-IAM-602", "iam", "HIGH", "CWE-284", "Condition allows any source IP",
    "aws:SourceIp 0.0.0.0/0 in a condition is no restriction at all.",
    "Restrict SourceIp to known ranges or remove the condition honestly.",
    "Condition-এ aws:SourceIp 0.0.0.0/0 — আসলে কোনো সীমাই নেই।",
    "SourceIp পরিচিত range-এ সীমিত করুন।"],
  ["INFRA-IAM-603", "iam", "CRITICAL", "CWE-732", "AssumeRole trust with public principal",
    "A trust policy allowing Principal * to sts:AssumeRole lets anyone obtain the role's credentials.",
    "Scope the trust to specific accounts/roles with ExternalId/MFA conditions.",
    "Trust policy-তে Principal * — যে কেউ role-এর credential নিতে পারে।",
    "Trust নির্দিষ্ট account/role-এ সীমিত করুন, ExternalId/MFA দিন।"],
  ["INFRA-IAM-604", "iam", "HIGH", "CWE-732", "Azure Owner at subscription scope",
    "An Owner role assignment at subscription scope grants full control including access management.",
    "Scope to resource group/resource and prefer Contributor or custom roles.",
    "Subscription scope-এ Azure Owner — access managementসহ পূর্ণ নিয়ন্ত্রণ।",
    "Resource group/resource scope-এ সীমিত করুন।"],
  ["INFRA-IAM-605", "iam", "HIGH", "CWE-732", "GCP primitive owner/editor role binding",
    "roles/owner or roles/editor grants broad project-wide permissions including IAM changes (owner).",
    "Use predefined/custom roles scoped to the needed permissions.",
    "GCP roles/owner বা editor — project জুড়ে বিস্তৃত ক্ষমতা।",
    "প্রয়োজন অনুযায়ী predefined/custom role ব্যবহার করুন।"],
  ["INFRA-IAM-606", "iam", "CRITICAL", "CWE-732", "GCP public IAM member",
    "allUsers / allAuthenticatedUsers in an IAM binding makes the resource accessible to the public / any Google account.",
    "Remove public members; grant to specific identities.",
    "IAM binding-এ allUsers/allAuthenticatedUsers — resource সবার জন্য খোলা।",
    "Public member বাদ দিয়ে নির্দিষ্ট identity-কে দিন।"],
  ["INFRA-IAM-607", "iam", "MEDIUM", "CWE-319", "Bucket policy without SecureTransport deny",
    "A bucket-style policy with a Principal but no aws:SecureTransport deny allows plaintext HTTP access (observation).",
    "Add a Deny statement for aws:SecureTransport = false.",
    "Bucket policy-তে SecureTransport deny নেই — plaintext HTTP চলতে পারে (পর্যবেক্ষণ)।",
    "aws:SecureTransport = false-এর জন্য Deny যোগ করুন।"],
  ["INFRA-IAM-608", "iam", "CRITICAL", "CWE-732", "KMS key policy public principal",
    "A KMS key policy granting Principal * lets anyone use/manage the key within the allowed actions.",
    "Scope key policy principals to specific accounts/roles.",
    "KMS key policy-তে Principal * — যে কেউ key ব্যবহার করতে পারে।",
    "Key policy principal নির্দিষ্ট account/role-এ সীমিত করুন।"],
  // ---- Image / supply chain gaps (INFRA-IMG-7xx) ----
  ["INFRA-IMG-701", "image", "MEDIUM", "CWE-1104", "Image manifest without digest pinning",
    "The supplied image manifest/config reference is tag-only or missing layer/config digests, so content identity is not verifiable.",
    "Reference images by sha256 digest and keep the manifest digests.",
    "Image manifest-এ digest নেই / শুধু tag — content-এর পরিচয় যাচাই করা যায় না।",
    "sha256 digest দিয়ে image reference করুন।"],
  ["INFRA-IMG-702", "image", "INFO", "CWE-1104", "No provenance/attestation metadata supplied",
    "The supplied SBOM/manifest metadata contains no provenance or attestation fields (observation only — absence in metadata is not proof none exists).",
    "Generate SLSA provenance attestations in CI and ship them with the image.",
    "সরবরাহ করা metadata-তে provenance/attestation নেই (পর্যবেক্ষণ মাত্র)।",
    "CI-তে SLSA provenance attestation তৈরি করে image-এর সঙ্গে রাখুন।"],
  ["INFRA-IMG-703", "image", "INFO", "CWE-347", "No signature annotation in supplied metadata",
    "No cosign/signature annotation was found in the supplied metadata. This tool does not verify signatures; presence would still need verification with trusted keys.",
    "Sign images (e.g. cosign) and verify with trusted keys at admission time.",
    "সরবরাহ করা metadata-তে signature annotation নেই। এই tool signature যাচাই করে না।",
    "Image sign করুন (যেমন cosign) ও admission-এ বিশ্বস্ত key দিয়ে যাচাই করুন।"],
];

export const INFRA_RULES: InfraRule[] = RULE_TUPLES.map(
  ([id, category, severity, cwe, name, explEn, fixEn, explBn, fixBn]) => ({
    id, category, severity, cwe,
    name: IL(name, name),
    explanation: IL(explBn, explEn),
    remediation: IL(fixBn, fixEn),
    framework: FW[category] ?? ["CIS Benchmarks"],
    version: INFRA_ANALYZER_VERSION,
  }));
export const INFRA_RULE_MAP = new Map(INFRA_RULES.map((r) => [r.id, r]));

function finding(
  id: string, evidence: string, resource: string,
  options: {
    line?: number;
    verification?: "CONFIRMED" | "POTENTIAL";
    severity?: Severity;
  } = {},
): CloudFinding {
  const rule = INFRA_RULE_MAP.get(id);
  if (!rule) throw new Error(`unknown infra rule ${id}`);
  return {
    id, name: rule.name.en, category: rule.category,
    severity: options.severity ?? rule.severity,
    confidence: options.verification === "POTENTIAL" ? 70 : 90,
    evidence: redact(evidence).slice(0, 512),
    resource: redact(resource).slice(0, 256),
    explanation: rule.explanation, remediation: rule.remediation,
    framework: rule.framework,
    verification: options.verification ?? "CONFIRMED",
    cwe: rule.cwe, line: options.line,
  };
}

function lineOf(text: string, index: number): number {
  return text.slice(0, Math.max(0, index)).split("\n").length;
}
function findLine(text: string, re: RegExp): number {
  const m = re.exec(text);
  return m ? lineOf(text, m.index) : 1;
}

function mergeAssessment(
  base: CloudAssessment, extra: CloudFinding[],
  notes: string[] = [], inventory: string[] = [],
  notAssessed: string[] = [],
): CloudAssessment {
  const seen = new Set(base.findings.map(
    (f) => `${f.id}|${f.evidence}`));
  const findings = [...base.findings];
  for (const f of extra) {
    const key = `${f.id}|${f.evidence}`;
    if (!seen.has(key)) { seen.add(key); findings.push(f); }
  }
  const capped = findings.slice(0, CLOUD_LIMITS.maxFindings);
  const riskCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of capped) riskCounts[f.severity]++;
  return {
    ...base, findings: capped, riskCounts,
    inventory: [...base.inventory, ...inventory],
    notes: [...base.notes, ...notes],
    notAssessed: [...base.notAssessed, ...notAssessed],
  };
}

function baseAssessment(
  name: string, format: string, findings: CloudFinding[],
  inventory: string[] = [], notAssessed: string[] = [],
  notes: string[] = [],
): CloudAssessment {
  const capped = findings.slice(0, CLOUD_LIMITS.maxFindings);
  const riskCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of capped) riskCounts[f.severity]++;
  return {
    name, format, findings: capped, inventory, notAssessed, notes,
    riskCounts,
  };
}

const SENSITIVE_PORT_SET = new Set([
  21, 22, 23, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 9200,
  11211, 27017,
]);

/* ================= Docker gaps ================= */

export function analyzeDockerignore(
  name: string, text: string,
): CloudAssessment {
  const entries = text.split(/\r?\n/)
    .map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  const findings: CloudFinding[] = [];
  const covers = (needle: string) => entries.some((e) =>
    e === needle || e.startsWith(`${needle}/`) || e === `${needle}*`
    || e === `**/${needle}` || e === `**/${needle}*`);
  const missing: string[] = [];
  if (!covers(".env")) missing.push(".env");
  if (!covers(".git")) missing.push(".git");
  if (missing.length) {
    findings.push(finding("INFRA-DKR-202",
      `${name}: .dockerignore does not exclude ${missing.join(", ")}`,
      name, { verification: "POTENTIAL" }));
  }
  return baseAssessment(name, "dockerignore", findings,
    [`.dockerignore with ${entries.length} entr${entries.length === 1 ? "y" : "ies"}`],
    ["whether a Dockerfile in the same context copies these paths"]);
}

export function analyzeDockerfileInfra(
  name: string, text: string,
): CloudAssessment {
  const base = analyzeDockerfile(name, text);
  const extra: CloudFinding[] = [];
  const stages = parseDockerfile(text);
  for (const stage of stages) {
    for (const ins of stage.instructions) {
      const args = ins.args;
      if (ins.op === "COPY" || ins.op === "ADD") {
        const parts = args.split(/\s+/).filter((p) => !p.startsWith("--"));
        const srcs = parts.slice(0, -1);
        if (srcs.some((s) => s === "." || s === "./")) {
          extra.push(finding("INFRA-DKR-203",
            `${name}:${ins.line} ${ins.op} copies the whole build context`,
            stage.base || name,
            { line: ins.line, verification: "POTENTIAL" }));
        }
        for (const src of srcs) {
          if (/(^|\/)(\.env(\..*)?|id_rsa|id_ed25519|.*\.pem|.*\.key|credentials(\.json)?|\.aws|\.ssh)(\/|$)/i
            .test(src)) {
            extra.push(finding("INFRA-DKR-204",
              `${name}:${ins.line} ${ins.op} copies sensitive file ${src} (content redacted)`,
              stage.base || name, { line: ins.line }));
          }
          if (ins.op === "ADD"
            && /\.(tar|tar\.gz|tgz|tar\.bz2|tar\.xz)$/i.test(src)
            && !/^https?:\/\//.test(src)) {
            extra.push(finding("INFRA-DKR-210",
              `${name}:${ins.line} ADD auto-extracts local archive ${src}`,
              stage.base || name,
              { line: ins.line, verification: "POTENTIAL" }));
          }
        }
      }
      if (ins.op === "RUN") {
        if (/\bapt(-get)?\s+install\b/.test(args)
          && (!/[a-z0-9][a-z0-9.+-]*=[0-9]/.test(args)
            || !/rm\s+-rf\s+\/var\/lib\/apt\/lists/.test(args))) {
          extra.push(finding("INFRA-DKR-205",
            `${name}:${ins.line} RUN apt-get install without version pins and/or list cleanup`,
            stage.base || name,
            { line: ins.line, verification: "POTENTIAL" }));
        }
        const pip = /\bpip3?\s+install\b([^&;|]*)/.exec(args);
        if (pip && (/--trusted-host/.test(args)
          || /--index-url\s+http:\/\//.test(args)
          || pip[1].split(/\s+/).filter((p) =>
            p && !p.startsWith("-")
            && !/^(pip|setuptools|wheel)$/.test(p))
            .some((p) => !p.includes("==")
              && !p.startsWith("-r") && !/requirements/.test(p)))) {
          extra.push(finding("INFRA-DKR-206",
            `${name}:${ins.line} RUN pip install unpinned or insecure index`,
            stage.base || name,
            { line: ins.line, verification: "POTENTIAL" }));
        }
        if (/\bcurl\b[^|;&]*\s(-k|--insecure)\b/.test(args)
          || /\bwget\b[^|;&]*--no-check-certificate/.test(args)) {
          extra.push(finding("INFRA-DKR-207",
            `${name}:${ins.line} RUN download disables TLS verification`,
            stage.base || name, { line: ins.line }));
        }
        if (/\bchmod\s+[^&;|]*(\+s|u\+s|g\+s|[0-7]*[2467][0-7]{3})\b/
          .test(args)) {
          extra.push(finding("INFRA-DKR-208",
            `${name}:${ins.line} RUN chmod sets setuid/setgid bit`,
            stage.base || name, { line: ins.line }));
        }
      }
      if ((ins.op === "ENV" || ins.op === "ARG")
        && /(NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0|PYTHONHTTPSVERIFY\s*=\s*0|GIT_SSL_NO_VERIFY\s*=\s*(1|true))/i
          .test(args)) {
        extra.push(finding("INFRA-DKR-209",
          `${name}:${ins.line} ${ins.op} disables TLS verification`,
          stage.base || name, { line: ins.line }));
      }
    }
  }
  return mergeAssessment(base, extra,
    ["Phase 56 INFRA-DKR gap rules applied on top of Phase 29 CLD-DKR"]);
}

function composeExtraFindings(
  name: string, svcName: string, svc: Obj,
): CloudFinding[] {
  const out: CloudFinding[] = [];
  const res = `service ${svcName}`;
  for (const ef of asList(svc.env_file)) {
    const path = isObj(ef) ? str(ef.path) : str(ef);
    if (/(^|\/)\.env/.test(path)) {
      out.push(finding("INFRA-DKR-211",
        `${name}: ${res} env_file ${path}`, res,
        { verification: "POTENTIAL" }));
    }
  }
  const deploy = isObj(svc.deploy) ? svc.deploy : {};
  const resources = isObj(deploy.resources) ? deploy.resources : {};
  if (!isObj(resources.limits) && !svc.mem_limit && !svc.cpus) {
    out.push(finding("INFRA-DKR-213",
      `${name}: ${res} has no resource limits`, res,
      { verification: "POTENTIAL" }));
  }
  const build = svc.build;
  if (isObj(build)) {
    const bargs = build.args;
    const entries: Array<[string, string]> = isObj(bargs)
      ? Object.entries(bargs).map(([k, v]) => [k, str(v)])
      : arr(bargs).map((e) => {
        const s = str(e); const eq = s.indexOf("=");
        return eq > 0 ? [s.slice(0, eq), s.slice(eq + 1)] : [s, ""];
      });
    for (const [k, v] of entries) {
      if (/(password|secret|token|api[_-]?key|private[_-]?key)/i.test(k)
        && v && !v.startsWith("${")) {
        out.push(finding("INFRA-DKR-214",
          `${name}: ${res} build arg ${k} has a plaintext value (redacted)`,
          res));
      }
    }
    const ctx = str(build.context);
    if (/^(https?:\/\/|git@|git:\/\/)/.test(ctx)
      && !/#[0-9a-f]{7,40}\b/i.test(ctx)) {
      out.push(finding("INFRA-DKR-215",
        `${name}: ${res} remote build context not pinned to a commit`,
        res, { verification: "POTENTIAL" }));
    }
  } else if (typeof build === "string"
    && /^(https?:\/\/|git@|git:\/\/)/.test(build)
    && !/#[0-9a-f]{7,40}\b/i.test(build)) {
    out.push(finding("INFRA-DKR-215",
      `${name}: ${res} remote build context not pinned to a commit`,
      res, { verification: "POTENTIAL" }));
  }
  for (const vol of arr(svc.volumes)) {
    const text = isObj(vol)
      ? `${str(vol.source)}:${str(vol.target)}${vol.read_only ? ":ro" : ""}`
      : str(vol);
    const [src, , mode] = text.split(":");
    const sensitive = /(^|\/)(\.ssh|\.aws|\.gnupg)(\/|$)/.test(src)
      || ["/home", "/var/run", "/usr", "/var/lib/docker"].some(
        (p) => src === p || src.startsWith(`${p}/`));
    if (sensitive && mode !== "ro") {
      out.push(finding("INFRA-DKR-216",
        `${name}: ${res} mounts sensitive host path ${src} read-write`,
        res));
    }
  }
  const netMode = str(svc.network_mode);
  if (/^(service|container):/.test(netMode)) {
    out.push(finding("INFRA-DKR-217",
      `${name}: ${res} network_mode ${netMode}`, res));
  }
  for (const sysctl of arr(svc.sysctls)) {
    const text = isObj(sysctl)
      ? Object.entries(sysctl).map(([k, v]) => `${k}=${String(v)}`).join(" ")
      : str(sysctl);
    if (/(net\.ipv4\.ip_forward|net\.ipv6\.conf\.all\.forwarding|kernel\.|fs\.mqueue|net\.core\.somaxconn\s*=\s*[0-9]{6,})/.test(text)) {
      out.push(finding("INFRA-DKR-218",
        `${name}: ${res} sysctl ${text}`, res));
    }
  }
  if (isObj(svc.sysctls)) {
    for (const [k, v] of Object.entries(svc.sysctls)) {
      if (/(net\.ipv4\.ip_forward|kernel\.|fs\.mqueue)/.test(k)) {
        out.push(finding("INFRA-DKR-218",
          `${name}: ${res} sysctl ${k}=${String(v)}`, res));
      }
    }
  }
  if (svc.read_only !== true) {
    out.push(finding("INFRA-DKR-219",
      `${name}: ${res} read_only is not true`, res,
      { verification: "POTENTIAL" }));
  }
  const capDrop = arr(svc.cap_drop).map((c) => str(c).toUpperCase());
  if (!capDrop.includes("ALL")) {
    out.push(finding("INFRA-DKR-220",
      `${name}: ${res} cap_drop does not include ALL`, res,
      { verification: "POTENTIAL" }));
  }
  return out;
}

export function analyzeComposeInfra(
  name: string, text: string,
): CloudAssessment {
  const base = analyzeCompose(name, text);
  const extra: CloudFinding[] = [];
  let root: Obj = {};
  try {
    const docs = parseYamlDocuments(text);
    if (isObj(docs[0])) root = docs[0];
  } catch { return base; }
  const services = isObj(root.services) ? root.services : {};
  for (const [svcName, svc] of Object.entries(services)) {
    if (isObj(svc)) extra.push(...composeExtraFindings(name, svcName, svc));
  }
  const secrets = isObj(root.secrets) ? root.secrets : {};
  for (const [secName, sec] of Object.entries(secrets)) {
    if (!isObj(sec)) continue;
    if (sec.external === true) continue;
    if (typeof sec.environment === "string" && sec.environment
      || typeof sec.content === "string" && sec.content) {
      extra.push(finding("INFRA-DKR-212",
        `${name}: secret ${secName} defined inline (value redacted)`,
        `secret ${secName}`));
    }
  }
  return mergeAssessment(base, extra,
    ["Phase 56 INFRA-DKR gap rules applied on top of Phase 29 CLD-DKR; "
     + "database-specific exposure stays with Phase 54 DBCFG rules"]);
}

/* ================= Kubernetes gaps ================= */

function podSpecOfInfra(doc: Obj): Obj | null {
  const kind = str(doc.kind);
  if (kind === "Pod") return isObj(doc.spec) ? doc.spec : null;
  const spec = isObj(doc.spec) ? doc.spec : {};
  const template = isObj(spec.template) ? spec.template : {};
  if (isObj(template.spec)) return template.spec;
  if (kind === "CronJob") {
    const jt = isObj(spec.jobTemplate) ? spec.jobTemplate : {};
    const js = isObj(jt.spec) ? jt.spec : {};
    const tpl = isObj(js.template) ? js.template : {};
    if (isObj(tpl.spec)) return tpl.spec;
  }
  return null;
}

export function analyzeKubernetesInfra(
  name: string, text: string,
): CloudAssessment {
  const base = analyzeKubernetes(name, text);
  const extra: CloudFinding[] = [];
  let docs: unknown[] = [];
  let duplicateKeys: string[] = [];
  try {
    const detail = parseYamlDocumentsDetailed(text);
    docs = detail.docs;
    duplicateKeys = detail.duplicateKeys;
  } catch { return base; }
  for (const raw of docs) {
    if (!isObj(raw)) continue;
    const kind = str(raw.kind) || "Unknown";
    const meta = isObj(raw.metadata) ? raw.metadata : {};
    const ns = str(meta.namespace);
    const res = `${kind} ${ns || "default"}/${str(meta.name) || "(unnamed)"}`;
    if (kind === "Namespace") {
      const labels = isObj(meta.labels) ? meta.labels : {};
      const enforce = str(labels["pod-security.kubernetes.io/enforce"]);
      if (!enforce || enforce === "privileged") {
        extra.push(finding("INFRA-K8S-311",
          `${name}: ${res} pod-security enforce is ${enforce || "unset"}`,
          res, { verification: "POTENTIAL" }));
      }
      continue;
    }
    if (kind === "ConfigMap") {
      const data = isObj(raw.data) ? raw.data : {};
      for (const [k, v] of Object.entries(data)) {
        if (/(password|passwd|secret|api[_-]?key|token|private[_-]?key)/i
          .test(k) && str(v) && !/^\$\{|^<|example|changeme/i.test(str(v))) {
          extra.push(finding("INFRA-K8S-310",
            `${name}: ${res} data.${k} has a plaintext value (redacted)`,
            res));
        }
      }
    }
    if (kind === "Ingress") {
      const spec = isObj(raw.spec) ? raw.spec : {};
      for (const rule of arr(spec.rules)) {
        if (!isObj(rule)) continue;
        const host = str(rule.host);
        if (host.startsWith("*.")) {
          extra.push(finding("INFRA-K8S-308",
            `${name}: ${res} wildcard host ${host}`, res));
        } else if (!host) {
          extra.push(finding("INFRA-K8S-309",
            `${name}: ${res} rule without host (catch-all)`, res,
            { verification: "POTENTIAL" }));
        }
      }
    }
    if (kind === "Service") {
      const spec = isObj(raw.spec) ? raw.spec : {};
      if (str(spec.type) === "ExternalName") {
        extra.push(finding("INFRA-K8S-318",
          `${name}: ${res} ExternalName -> ${str(spec.externalName)}`,
          res, { verification: "POTENTIAL" }));
      }
    }
    const podSpec = podSpecOfInfra(raw);
    if (!podSpec) continue;
    if (!ns) {
      extra.push(finding("INFRA-K8S-303",
        `${name}: ${res} has no namespace (default)`, res,
        { verification: "POTENTIAL" }));
    }
    const saName = str(podSpec.serviceAccountName);
    if (saName === "default") {
      extra.push(finding("INFRA-K8S-304",
        `${name}: ${res} uses the default ServiceAccount`, res));
    } else if (!saName && podSpec.automountServiceAccountToken !== false) {
      extra.push(finding("INFRA-K8S-302",
        `${name}: ${res} automounts the default ServiceAccount token`,
        res, { verification: "POTENTIAL" }));
    }
    if (arr(podSpec.hostAliases).length) {
      extra.push(finding("INFRA-K8S-313",
        `${name}: ${res} sets hostAliases`, res,
        { verification: "POTENTIAL" }));
    }
    if (podSpec.shareProcessNamespace === true) {
      extra.push(finding("INFRA-K8S-314",
        `${name}: ${res} shareProcessNamespace: true`, res));
    }
    const podSec = isObj(podSpec.securityContext)
      ? podSpec.securityContext : {};
    const seccomp = isObj(podSec.seccompProfile)
      ? str(podSec.seccompProfile.type) : "";
    if (seccomp === "Unconfined") {
      extra.push(finding("INFRA-K8S-312",
        `${name}: ${res} seccompProfile type Unconfined`, res));
    }
    for (const sysctl of arr(podSec.sysctls)) {
      if (!isObj(sysctl)) continue;
      const sname = str(sysctl.name);
      if (/^(kernel\.|fs\.mqueue\.|net\.ipv4\.ip_forward|net\.ipv6\.conf\.all\.forwarding)/.test(sname)) {
        extra.push(finding("INFRA-K8S-317",
          `${name}: ${res} unsafe sysctl ${sname}`, res));
      }
    }
    for (const vol of arr(podSpec.volumes)) {
      if (!isObj(vol) || !isObj(vol.projected)) continue;
      for (const source of arr(vol.projected.sources)) {
        if (!isObj(source) || !isObj(source.serviceAccountToken)) continue;
        const exp = Number(source.serviceAccountToken.expirationSeconds ?? 0);
        if (exp > 86400) {
          extra.push(finding("INFRA-K8S-316",
            `${name}: ${res} projected token expirationSeconds ${exp}`,
            res));
        }
      }
    }
    const containers = [...arr(podSpec.containers),
      ...arr(podSpec.initContainers)].filter(isObj);
    for (const container of containers) {
      const cname = str(container.name) || "container";
      const where = `${res} container ${cname}`;
      const sec = isObj(container.securityContext)
        ? container.securityContext : {};
      const caps = isObj(sec.capabilities) ? sec.capabilities : {};
      const drop = arr(caps.drop).map((c) => str(c).toUpperCase());
      if (!drop.includes("ALL")) {
        extra.push(finding("INFRA-K8S-301",
          `${name}: ${where} capabilities.drop does not include ALL`,
          res, { verification: "POTENTIAL" }));
      }
      const image = str(container.image);
      const policy = str(container.imagePullPolicy);
      if (image && !parseImageRef(image).digest
        && (policy === "IfNotPresent" || policy === "Never")) {
        extra.push(finding("INFRA-K8S-305",
          `${name}: ${where} imagePullPolicy ${policy} with non-digest image ${image}`,
          res, { verification: "POTENTIAL" }));
      }
      const resources = isObj(container.resources)
        ? container.resources : {};
      const requests = isObj(resources.requests) ? resources.requests : {};
      if (!requests.cpu && !requests.memory) {
        extra.push(finding("INFRA-K8S-306",
          `${name}: ${where} has no cpu/memory requests`, res,
          { verification: "POTENTIAL" }));
      }
      if (!isObj(container.livenessProbe)
        && !isObj(container.readinessProbe)) {
        extra.push(finding("INFRA-K8S-307",
          `${name}: ${where} declares no liveness/readiness probes`,
          res, { verification: "POTENTIAL" }));
      }
      for (const port of arr(container.ports)) {
        if (isObj(port) && Number(port.hostPort ?? 0) > 0) {
          extra.push(finding("INFRA-K8S-315",
            `${name}: ${where} hostPort ${String(port.hostPort)}`, res));
        }
      }
      const cSeccomp = isObj(sec.seccompProfile)
        ? str(sec.seccompProfile.type) : "";
      if (cSeccomp === "Unconfined") {
        extra.push(finding("INFRA-K8S-312",
          `${name}: ${where} seccompProfile type Unconfined`, res));
      }
    }
  }
  const notes = ["Phase 56 INFRA-K8S gap rules applied on top of "
    + "Phase 29 CLD-K8S/CLD-RBAC"];
  if (duplicateKeys.length) {
    notes.push(`YAML duplicate keys detected: ${duplicateKeys.join("; ")}`);
  }
  return mergeAssessment(base, extra, notes);
}

/* ================= HCL subset parser + expression evaluation ==
 * Blocks, attributes, nested blocks, heredocs. Expression
 * evaluation covers literals, lists/maps, string interpolation,
 * var./local. references (defaults + supplied tfvars), literal
 * conditionals and jsonencode/tostring/format with literal args.
 * Anything else evaluates to NOT_ASSESSED (known=false) and is
 * never guessed. Terraform/OpenTofu are never executed. */

export interface HclBlock {
  type: string; labels: string[]; line: number;
  attrs: Map<string, { expr: string; line: number }>;
  blocks: HclBlock[];
}
export interface HclDoc { blocks: HclBlock[]; errors: string[] }

function stripHclComments(text: string): string {
  let out = "";
  let i = 0;
  let inString = false;
  while (i < text.length) {
    const c = text[i];
    const next = text[i + 1] ?? "";
    if (inString) {
      out += c;
      if (c === "\\" && next) { out += next; i += 2; continue; }
      if (c === '"') inString = false;
      i++;
      continue;
    }
    if (c === '"') { inString = true; out += c; i++; continue; }
    if (c === "<" && next === "<") {
      // Heredoc: copy verbatim through its terminator line.
      const m = /^<<-?\s*([A-Za-z0-9_]+)/.exec(text.slice(i));
      if (m) {
        const term = m[1];
        const endRe = new RegExp(`^\\s*${term}\\s*$`, "m");
        const rest = text.slice(i);
        const end = endRe.exec(rest);
        const chunk = end
          ? rest.slice(0, end.index + end[0].length) : rest;
        out += chunk;
        i += chunk.length;
        continue;
      }
    }
    if ((c === "#" || (c === "/" && next === "/"))) {
      while (i < text.length && text[i] !== "\n") { out += " "; i++; }
      continue;
    }
    if (c === "/" && next === "*") {
      out += "  "; i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) {
        out += text[i] === "\n" ? "\n" : " ";
        i++;
      }
      out += "  "; i += 2;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

export function parseHcl(text: string): HclDoc {
  const src = stripHclComments(text.slice(0, CLOUD_LIMITS.maxTextBytes));
  const errors: string[] = [];
  let pos = 0;
  const lineAt = (idx: number) => src.slice(0, idx).split("\n").length;
  const skipWs = () => {
    while (pos < src.length && /[\s,]/.test(src[pos])) pos++;
  };
  function readIdent(): string {
    skipWs();
    const m = /^[A-Za-z_][A-Za-z0-9_-]*/.exec(src.slice(pos));
    if (!m) return "";
    pos += m[0].length;
    return m[0];
  }
  function readString(): string {
    // pos at opening quote; returns raw inner text
    let i = pos + 1;
    let out = "";
    while (i < src.length && src[i] !== '"') {
      if (src[i] === "\\" && i + 1 < src.length) {
        out += src[i] + src[i + 1];
        i += 2;
        continue;
      }
      out += src[i];
      i++;
    }
    pos = Math.min(i + 1, src.length);
    return out;
  }
  function captureExpr(): string {
    skipWs();
    const start = pos;
    let depth = 0;
    let inString = false;
    while (pos < src.length) {
      const c = src[pos];
      if (inString) {
        if (c === "\\") { pos += 2; continue; }
        if (c === '"') inString = false;
        pos++;
        continue;
      }
      if (c === '"') { inString = true; pos++; continue; }
      if (c === "<" && src[pos + 1] === "<") {
        const m = /^<<-?\s*([A-Za-z0-9_]+)/.exec(src.slice(pos));
        if (m) {
          const endRe = new RegExp(`^\\s*${m[1]}\\s*$`, "m");
          const rest = src.slice(pos);
          const end = endRe.exec(rest);
          pos += end ? end.index + end[0].length : rest.length;
          continue;
        }
      }
      if ("([{".includes(c)) depth++;
      else if (")]}".includes(c)) {
        if (depth === 0) break;
        depth--;
      } else if (c === "\n" && depth === 0) break;
      pos++;
    }
    return src.slice(start, pos).trim();
  }
  function parseBody(endBrace: boolean, depth: number): HclBlock {
    const block: HclBlock = {
      type: "", labels: [], line: 1, attrs: new Map(), blocks: [],
    };
    if (depth > 30) { errors.push("hcl-too-deep"); return block; }
    for (;;) {
      skipWs();
      if (pos >= src.length) break;
      if (src[pos] === "}") {
        pos++;
        if (endBrace) break;
        continue;
      }
      const startPos = pos;
      const ident = readIdent();
      if (!ident) { pos++; continue; }
      skipWs();
      if (src[pos] === "=" && src[pos + 1] !== "=") {
        pos++;
        const expr = captureExpr();
        block.attrs.set(ident, { expr, line: lineAt(startPos) });
        continue;
      }
      // Block: labels are strings or bare identifiers, then {
      const labels: string[] = [];
      for (;;) {
        skipWs();
        if (src[pos] === '"') { labels.push(readString()); continue; }
        if (src[pos] === "{") break;
        const label = readIdent();
        if (!label) break;
        labels.push(label);
      }
      skipWs();
      if (src[pos] === "{") {
        pos++;
        const child = parseBody(true, depth + 1);
        child.type = ident;
        child.labels = labels;
        child.line = lineAt(startPos);
        block.blocks.push(child);
      } else {
        errors.push(`hcl-syntax line ${lineAt(startPos)}`);
        // Resync to next line.
        while (pos < src.length && src[pos] !== "\n") pos++;
      }
    }
    return block;
  }
  const root = parseBody(false, 0);
  return { blocks: root.blocks, errors };
}

export interface HclValue { known: boolean; value: unknown }
const UNKNOWN: HclValue = { known: false, value: null };
const known = (value: unknown): HclValue => ({ known: true, value });

function splitTopLevel(s: string, sep: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let inString = false;
  let cur = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inString) {
      cur += c;
      if (c === "\\" && i + 1 < s.length) { cur += s[++i]; continue; }
      if (c === '"') inString = false;
      continue;
    }
    if (c === '"') { inString = true; cur += c; continue; }
    if ("([{".includes(c)) depth++;
    else if (")]}".includes(c)) depth--;
    if (c === sep && depth === 0) { parts.push(cur); cur = ""; continue; }
    if (sep === "\n" && c === "," && depth === 0) {
      parts.push(cur); cur = ""; continue;
    }
    cur += c;
  }
  if (cur.trim()) parts.push(cur);
  return parts;
}

export interface HclContext {
  vars: Map<string, HclValue>;
  locals: Map<string, HclValue>;
}

export function evalHclExpr(
  exprRaw: string, ctx: HclContext, depth = 0,
): HclValue {
  if (depth > 12) return UNKNOWN;
  const expr = exprRaw.trim();
  if (!expr) return UNKNOWN;
  // Heredoc
  const heredoc = /^<<-?\s*([A-Za-z0-9_]+)\n([\s\S]*?)\n\s*\1\s*$/
    .exec(expr);
  if (heredoc) return evalHclTemplate(heredoc[2], ctx, depth);
  // Conditional with literal condition
  const condParts = splitTopLevel(expr, "?");
  if (condParts.length === 2) {
    const branches = splitTopLevel(condParts[1], ":");
    if (branches.length === 2) {
      const cond = evalHclExpr(condParts[0], ctx, depth + 1);
      if (cond.known && typeof cond.value === "boolean") {
        return evalHclExpr(
          cond.value ? branches[0] : branches[1], ctx, depth + 1);
      }
      return UNKNOWN;
    }
  }
  if (/^(true|false)$/.test(expr)) return known(expr === "true");
  if (expr === "null") return known(null);
  if (/^-?\d+(\.\d+)?$/.test(expr)) return known(Number(expr));
  if (expr.startsWith('"') && expr.endsWith('"') && expr.length >= 2) {
    return evalHclTemplate(expr.slice(1, -1), ctx, depth);
  }
  const varRef = /^(var|local)\.([A-Za-z0-9_-]+)$/.exec(expr);
  if (varRef) {
    const map = varRef[1] === "var" ? ctx.vars : ctx.locals;
    return map.get(varRef[2]) ?? UNKNOWN;
  }
  if (expr.startsWith("[") && expr.endsWith("]")) {
    const inner = expr.slice(1, -1).trim();
    if (!inner) return known([]);
    const items = splitTopLevel(inner, ",")
      .map((p) => evalHclExpr(p, ctx, depth + 1));
    return items.every((i) => i.known)
      ? known(items.map((i) => i.value)) : UNKNOWN;
  }
  if (expr.startsWith("{") && expr.endsWith("}")) {
    return evalHclObject(expr.slice(1, -1), ctx, depth);
  }
  const fn = /^([A-Za-z0-9_]+)\(([\s\S]*)\)$/.exec(expr);
  if (fn) {
    const args = splitTopLevel(fn[2], ",")
      .map((p) => evalHclExpr(p, ctx, depth + 1));
    if (fn[1] === "jsonencode" && args.length === 1) return args[0];
    if (fn[1] === "tostring" && args.length === 1 && args[0].known) {
      return known(String(args[0].value));
    }
    if (fn[1] === "format" && args.length >= 1
      && args.every((a) => a.known)) {
      let i = 1;
      return known(String(args[0].value).replace(/%[sd]/g,
        () => String(args[i++]?.value ?? "")));
    }
    return UNKNOWN;
  }
  // Parenthesised
  if (expr.startsWith("(") && expr.endsWith(")")) {
    return evalHclExpr(expr.slice(1, -1), ctx, depth + 1);
  }
  return UNKNOWN;
}

function evalHclTemplate(
  template: string, ctx: HclContext, depth: number,
): HclValue {
  let ok = true;
  const out = template.replace(/\$\{([^}]*)\}/g, (_m, inner: string) => {
    const v = evalHclExpr(inner, ctx, depth + 1);
    if (!v.known) { ok = false; return ""; }
    return String(v.value);
  });
  return ok ? known(out.replace(/\\"/g, '"').replace(/\\\\/g, "\\"))
    : UNKNOWN;
}

function evalHclObject(
  inner: string, ctx: HclContext, depth: number,
): HclValue {
  const out: Obj = {};
  const entries = splitTopLevel(inner, "\n")
    .flatMap((p) => splitTopLevel(p, ","));
  for (const entry of entries) {
    const m = /^\s*"?([A-Za-z0-9_./:-]+)"?\s*[=:]\s*([\s\S]+)$/
      .exec(entry.trim());
    if (!m) {
      if (entry.trim()) return UNKNOWN;
      continue;
    }
    const v = evalHclExpr(m[2], ctx, depth + 1);
    if (!v.known) return UNKNOWN;
    out[m[1]] = v.value;
  }
  return known(out);
}

export function hclContext(
  doc: HclDoc, tfvarsText?: string,
): HclContext {
  const ctx: HclContext = { vars: new Map(), locals: new Map() };
  for (const block of doc.blocks) {
    if (block.type === "variable" && block.labels[0]) {
      const def = block.attrs.get("default");
      if (def) {
        ctx.vars.set(block.labels[0], evalHclExpr(def.expr, ctx));
      }
    }
  }
  if (tfvarsText) {
    const tfvars = parseHcl(tfvarsText);
    // tfvars is attribute-only; parseHcl puts attrs on root via a
    // synthetic pass: re-parse lines as assignments.
    void tfvars;
    for (const line of tfvarsText.split(/\r?\n/)) {
      const m = /^\s*([A-Za-z0-9_-]+)\s*=\s*(.+)$/.exec(line);
      if (m) ctx.vars.set(m[1], evalHclExpr(m[2], ctx));
    }
  }
  for (const block of doc.blocks) {
    if (block.type === "locals") {
      for (const [key, attr] of block.attrs) {
        ctx.locals.set(key, evalHclExpr(attr.expr, ctx));
      }
    }
  }
  return ctx;
}

function hclAttr(
  block: HclBlock, name: string, ctx: HclContext,
): HclValue {
  const attr = block.attrs.get(name);
  return attr ? evalHclExpr(attr.expr, ctx) : UNKNOWN;
}
function hclAttrRaw(block: HclBlock, name: string): string {
  return block.attrs.get(name)?.expr ?? "";
}
function blockText(block: HclBlock): string {
  const parts: string[] = [];
  for (const [k, v] of block.attrs) parts.push(`${k} = ${v.expr}`);
  for (const child of block.blocks) {
    parts.push(`${child.type} ${child.labels.join(" ")} { `
      + `${blockText(child)} }`);
  }
  return parts.join("\n");
}

const SECRET_NAME_RE =
  /(password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?token|api[_-]?token|access[_-]?token|_token\b|token_)/i;

export function analyzeTerraformInfra(
  name: string, text: string, tfvarsText?: string,
): CloudAssessment {
  const base = analyzeTerraform(name, text);
  const extra: CloudFinding[] = [];
  const doc = parseHcl(text);
  const ctx = hclContext(doc, tfvarsText);
  const resources = doc.blocks.filter((b) => b.type === "resource");
  const hasPublicAccessBlock = resources.some(
    (b) => b.labels[0] === "aws_s3_bucket_public_access_block");
  for (const block of doc.blocks) {
    const res = block.labels.length
      ? `${block.type}.${block.labels.join(".")}` : block.type;
    if (block.type === "module") {
      const source = hclAttr(block, "source", ctx);
      const version = hclAttr(block, "version", ctx);
      const src = source.known ? String(source.value) : "";
      const isGit = /^(git::|github\.com|git@)/.test(src)
        || src.includes(".git");
      const pinned = isGit
        ? /[?&]ref=[0-9a-f]{7,40}\b/i.test(src)
        : version.known && String(version.value).trim() !== ""
          && !/^[*>=<~]/.test(String(version.value).trim());
      const local = src.startsWith("./") || src.startsWith("../");
      if (src && !local && !pinned) {
        extra.push(finding("INFRA-IAC-401",
          `${name}:${block.line} module ${block.labels[0] ?? ""} source ${src} not pinned`,
          res, { line: block.line, verification: "POTENTIAL" }));
      }
    }
    if (block.type === "terraform") {
      for (const child of block.blocks) {
        if (child.type !== "backend") continue;
        const encrypt = hclAttr(child, "encrypt", ctx);
        const locked = child.attrs.has("dynamodb_table")
          || hclAttr(child, "use_lockfile", ctx).value === true;
        if (child.labels[0] === "s3"
          && (encrypt.value !== true || !locked)) {
          extra.push(finding("INFRA-IAC-402",
            `${name}:${child.line} s3 backend encrypt=${encrypt.known ? String(encrypt.value) : "unset"} locking=${locked ? "yes" : "no"}`,
            "terraform.backend.s3",
            { line: child.line, verification: "POTENTIAL" }));
        }
      }
    }
    if (block.type === "provider") {
      for (const key of ["access_key", "secret_key"]) {
        const v = hclAttr(block, key, ctx);
        if (v.known && typeof v.value === "string" && v.value
          && !v.value.startsWith("${")) {
          extra.push(finding("INFRA-IAC-403",
            `${name}:${block.line} provider ${block.labels[0] ?? ""} ${key} literal (redacted)`,
            res, { line: block.line }));
        }
      }
    }
    if (block.type === "variable" && block.labels[0]
      && SECRET_NAME_RE.test(block.labels[0])) {
      const def = hclAttr(block, "default", ctx);
      if (def.known && typeof def.value === "string" && def.value) {
        extra.push(finding("INFRA-IAC-416",
          `${name}:${block.line} variable ${block.labels[0]} has a literal default (redacted)`,
          res, { line: block.line }));
      }
    }
    if (block.type === "locals") {
      for (const [key] of block.attrs) {
        if (!SECRET_NAME_RE.test(key)) continue;
        const v = ctx.locals.get(key);
        if (v?.known && typeof v.value === "string" && v.value) {
          extra.push(finding("INFRA-IAC-420",
            `${name}:${block.line} local ${key} is a literal secret (redacted)`,
            res, { line: block.line }));
        }
      }
    }
    if (block.type === "output" && block.labels[0]) {
      const valueExpr = hclAttrRaw(block, "value");
      const sensitive = hclAttr(block, "sensitive", ctx);
      if (SECRET_NAME_RE.test(block.labels[0])
        || SECRET_NAME_RE.test(valueExpr)) {
        if (sensitive.value !== true) {
          extra.push(finding("INFRA-IAC-418",
            `${name}:${block.line} output ${block.labels[0]} not marked sensitive`,
            res, { line: block.line, verification: "POTENTIAL" }));
        }
      }
    }
    if (block.type === "data"
      && block.labels[0] === "aws_iam_policy_document") {
      const body = blockText(block);
      if (/identifiers\s*=\s*\[\s*"\*"\s*\]/.test(body)
        || /type\s*=\s*"\*"/.test(body)) {
        extra.push(finding("INFRA-IAC-419",
          `${name}:${block.line} ${res} principals include *`, res,
          { line: block.line }));
      }
    }
    if (block.type !== "resource") continue;
    const type = block.labels[0] ?? "";
    const body = blockText(block);
    const attr = (n: string) => hclAttr(block, n, ctx);
    if (type === "aws_s3_bucket") {
      const blockRes = resources.find(
        (b) => b.labels[0] === "aws_s3_bucket_public_access_block");
      let fullBlock = false;
      if (blockRes) {
        fullBlock = ["block_public_acls", "block_public_policy",
          "ignore_public_acls", "restrict_public_buckets"]
          .every((k) => hclAttr(blockRes, k, ctx).value === true);
      }
      if (!hasPublicAccessBlock || !fullBlock) {
        extra.push(finding("INFRA-IAC-404",
          `${name}:${block.line} ${res} without full public access block in supplied file`,
          res, { line: block.line, verification: "POTENTIAL" }));
      }
    }
    if (/aws_iam_(policy|role_policy|user_policy|group_policy)/.test(type)
      || type === "aws_iam_role") {
      const policyText = `${hclAttrRaw(block, "policy")} `
        + `${hclAttrRaw(block, "assume_role_policy")} ${body}`;
      if (/"Action"\s*:\s*(\"\*\"|\[\s*\"\*\"\s*\])/.test(policyText)
        || /Action\s*=\s*"\*"/.test(policyText)
        || /actions\s*=\s*\[\s*"\*"\s*\]/.test(policyText)) {
        extra.push(finding("INFRA-IAC-405",
          `${name}:${block.line} ${res} IAM policy grants Action *`,
          res, { line: block.line }));
      }
    }
    if (/policy_attachment/.test(type)
      && /AdministratorAccess/.test(body)) {
      extra.push(finding("INFRA-IAC-406",
        `${name}:${block.line} ${res} attaches AdministratorAccess`,
        res, { line: block.line }));
    }
    if (type === "aws_db_instance" || type === "aws_rds_cluster_instance"
      || type === "aws_rds_cluster") {
      const retention = attr("backup_retention_period");
      const skip = attr("skip_final_snapshot");
      if ((retention.known && Number(retention.value) === 0)
        || skip.value === true) {
        extra.push(finding("INFRA-IAC-407",
          `${name}:${block.line} ${res} backup_retention_period=${retention.known ? String(retention.value) : "unset"} skip_final_snapshot=${skip.known ? String(skip.value) : "unset"}`,
          res, { line: block.line, verification: "POTENTIAL" }));
      }
    }
    if (type === "aws_ebs_volume") {
      const enc = attr("encrypted");
      if (enc.value !== true) {
        extra.push(finding("INFRA-IAC-408",
          `${name}:${block.line} ${res} encrypted is ${enc.known ? String(enc.value) : "unset"}`,
          res, { line: block.line, verification: "POTENTIAL" }));
      }
    }
    if (type === "aws_kms_key"
      && attr("enable_key_rotation").value !== true) {
      extra.push(finding("INFRA-IAC-409",
        `${name}:${block.line} ${res} enable_key_rotation is not true`,
        res, { line: block.line, verification: "POTENTIAL" }));
    }
    if (type === "aws_cloudtrail"
      && (attr("enable_log_file_validation").value === false
        || attr("is_multi_region_trail").value === false)) {
      extra.push(finding("INFRA-IAC-410",
        `${name}:${block.line} ${res} log validation / multi-region disabled`,
        res, { line: block.line, verification: "POTENTIAL" }));
    }
    if (type === "azurerm_storage_account") {
      const pub = attr("allow_blob_public_access");
      const pub2 = attr("allow_nested_items_to_be_public");
      const tls = attr("min_tls_version");
      if (pub.value === true || pub2.value === true
        || (tls.known && /TLS1_[01]\b/.test(String(tls.value)))) {
        extra.push(finding("INFRA-IAC-411",
          `${name}:${block.line} ${res} public blob access or old TLS`,
          res, { line: block.line }));
      }
    }
    if (type === "azurerm_network_security_rule"
      || type === "azurerm_network_security_group") {
      const srcPrefix = attr("source_address_prefix");
      const destPort = attr("destination_port_range");
      const open = (srcPrefix.known
        && ["*", "Internet", "0.0.0.0/0"].includes(String(srcPrefix.value)))
        || /source_address_prefix\s*=\s*"\*"/.test(body);
      const portText = destPort.known ? String(destPort.value) : body;
      const ports = [...portText.matchAll(/\b(\d{2,5})\b/g)]
        .map((m) => Number(m[1]));
      if (open && ports.some((p) => SENSITIVE_PORT_SET.has(p))) {
        extra.push(finding("INFRA-IAC-412",
          `${name}:${block.line} ${res} sensitive port open to internet`,
          res, { line: block.line }));
      }
    }
    if (type === "google_storage_bucket"
      && attr("uniform_bucket_level_access").value === false) {
      extra.push(finding("INFRA-IAC-413",
        `${name}:${block.line} ${res} uniform_bucket_level_access = false`,
        res, { line: block.line }));
    }
    if (/google_storage_bucket_iam_(member|binding)/.test(type)
      && /allUsers|allAuthenticatedUsers/.test(body)) {
      extra.push(finding("INFRA-IAC-413",
        `${name}:${block.line} ${res} grants public member`, res,
        { line: block.line }));
    }
    if (type === "google_compute_firewall") {
      const ranges = attr("source_ranges");
      const open = (ranges.known && Array.isArray(ranges.value)
        && ranges.value.includes("0.0.0.0/0"))
        || /0\.0\.0\.0\/0/.test(hclAttrRaw(block, "source_ranges"));
      const ports = [...body.matchAll(/ports\s*=\s*\[([^\]]*)\]/g)]
        .flatMap((m) => [...m[1].matchAll(/\d+/g)]
          .map((x) => Number(x[0])));
      if (open && ports.some((p) => SENSITIVE_PORT_SET.has(p))) {
        extra.push(finding("INFRA-IAC-414",
          `${name}:${block.line} ${res} sensitive port open to 0.0.0.0/0`,
          res, { line: block.line }));
      }
    }
    if (type === "google_sql_database_instance") {
      if (/ipv4_enabled\s*=\s*true/.test(body)
        || /require_ssl\s*=\s*false/.test(body)) {
        extra.push(finding("INFRA-IAC-415",
          `${name}:${block.line} ${res} public IPv4 enabled or SSL not required`,
          res, { line: block.line }));
      }
    }
  }
  const notes = [
    "Phase 56 HCL expression subset evaluated (variables/locals/"
    + "interpolation/literal conditionals); unknown expressions are "
    + "NOT_ASSESSED, never guessed. Terraform/OpenTofu not executed.",
    ...doc.errors.map((e) => `HCL parse note: ${e}`),
  ];
  return mergeAssessment(base, extra, notes, [],
    ["module contents, remote state and deployed drift"]);
}

export function analyzeTfvars(
  name: string, text: string,
): CloudAssessment {
  const findings: CloudFinding[] = [
    ...secretFindings(name, text, "iac")];
  const ctx: HclContext = { vars: new Map(), locals: new Map() };
  text.split(/\r?\n/).forEach((line, idx) => {
    const m = /^\s*([A-Za-z0-9_-]+)\s*=\s*(.+)$/.exec(line);
    if (!m || !SECRET_NAME_RE.test(m[1])) return;
    const v = evalHclExpr(m[2], ctx);
    if (v.known && typeof v.value === "string" && v.value
      && !/example|changeme/i.test(v.value)) {
      findings.push(finding("INFRA-IAC-417",
        `${name}:${idx + 1} ${m[1]} assigned a literal secret (redacted)`,
        name, { line: idx + 1 }));
    }
  });
  return baseAssessment(name, "tfvars", findings,
    ["Terraform variable values (static parse only)"],
    ["where these values are deployed"]);
}

/* ================= CloudFormation (JSON + YAML) ================= */

export function analyzeCloudFormationInfra(
  name: string, text: string,
): CloudAssessment {
  let root: Obj | null = null;
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (isObj(parsed)) root = parsed;
    } catch { /* handled below */ }
  } else {
    try {
      const docs = parseYamlDocuments(text);
      if (isObj(docs[0])) root = docs[0];
    } catch (err) {
      return baseAssessment(name, "cloudformation",
        secretFindings(name, text, "iac"), [],
        ["template structure (YAML subset parser rejected the input)"],
        [`parse error: ${err instanceof Error ? err.message : "unknown"}`]);
    }
  }
  if (!root) {
    return baseAssessment(name, "cloudformation",
      secretFindings(name, text, "iac"), [],
      ["template structure (unparseable)"], []);
  }
  const base = analyzeCloudFormation(
    name, root, secretFindings(name, text, "iac"));
  const extra: CloudFinding[] = [];
  const resources = isObj(root.Resources) ? root.Resources : {};
  for (const [rName, resource] of Object.entries(resources)) {
    if (!isObj(resource)) continue;
    const type = str(resource.Type);
    const props = isObj(resource.Properties) ? resource.Properties : {};
    if (type === "AWS::S3::Bucket") {
      const pab = isObj(props.PublicAccessBlockConfiguration)
        ? props.PublicAccessBlockConfiguration : null;
      const full = pab !== null
        && ["BlockPublicAcls", "BlockPublicPolicy",
          "IgnorePublicAcls", "RestrictPublicBuckets"]
          .every((k) => pab[k] === true);
      if (!full) {
        extra.push(finding("INFRA-IAC-421",
          `${name}: ${rName} PublicAccessBlockConfiguration missing/incomplete`,
          rName, { verification: "POTENTIAL" }));
      }
    }
    if (type === "AWS::EC2::SecurityGroup") {
      for (const rule of arr(props.SecurityGroupIngress)) {
        if (!isObj(rule) || str(rule.CidrIpv6) !== "::/0") continue;
        const from = Number(rule.FromPort ?? 0);
        const to = Number(rule.ToPort ?? 65535);
        const sensitive = [...SENSITIVE_PORT_SET]
          .some((p) => p >= from && p <= to);
        extra.push(finding("INFRA-IAC-422",
          `${name}: ${rName} ingress ${from}-${to} from ::/0`, rName,
          { severity: sensitive ? "CRITICAL" : "HIGH" }));
      }
    }
    if (type === "AWS::RDS::DBInstance"
      && Number(props.BackupRetentionPeriod ?? -1) === 0) {
      extra.push(finding("INFRA-IAC-423",
        `${name}: ${rName} BackupRetentionPeriod: 0`, rName,
        { verification: "POTENTIAL" }));
    }
    if (type === "AWS::Lambda::Function") {
      const env = isObj(props.Environment) ? props.Environment : {};
      const vars = isObj(env.Variables) ? env.Variables : {};
      for (const [k, v] of Object.entries(vars)) {
        if (SECRET_NAME_RE.test(k) && typeof v === "string" && v
          && !/^\$\{|example|changeme/i.test(v)) {
          extra.push(finding("INFRA-IAC-424",
            `${name}: ${rName} environment ${k} literal secret (redacted)`,
            rName));
        }
      }
    }
    if (type === "AWS::EC2::Volume" && props.Encrypted !== true) {
      extra.push(finding("INFRA-IAC-425",
        `${name}: ${rName} Encrypted is not true`, rName,
        { verification: "POTENTIAL" }));
    }
  }
  return mergeAssessment(base, extra,
    ["CloudFormation YAML intrinsic functions (!Ref/!Sub/!GetAtt…) "
     + "parsed as opaque references; template is never deployed"]);
}

/* ================= Bicep subset ================= */

function bicepBlocks(text: string): Array<{
  name: string; type: string; body: string; line: number;
}> {
  const out: Array<{ name: string; type: string; body: string; line: number }> = [];
  const re = /resource\s+([A-Za-z0-9_]+)\s+'([^']+)'\s*(?:=\s*)?(?:existing\s*)?\{/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null && out.length < 300) {
    let depth = 1;
    let i = re.lastIndex;
    let inString = false;
    while (i < text.length && depth > 0) {
      const c = text[i];
      if (inString) {
        if (c === "'" && text[i - 1] !== "\\") inString = false;
      } else if (c === "'") inString = true;
      else if (c === "{") depth++;
      else if (c === "}") depth--;
      i++;
    }
    out.push({
      name: m[1], type: m[2],
      body: text.slice(re.lastIndex, Math.max(re.lastIndex, i - 1)),
      line: lineOf(text, m.index),
    });
    re.lastIndex = i;
  }
  return out;
}

export function analyzeBicep(
  name: string, text: string,
): CloudAssessment {
  const findings: CloudFinding[] = [...secretFindings(name, text, "iac")];
  const inventory: string[] = [];
  for (const block of bicepBlocks(text)) {
    const res = `${block.type} ${block.name}`;
    inventory.push(res);
    const body = block.body;
    if (/Microsoft\.Storage\/storageAccounts/i.test(block.type)
      && (/allowBlobPublicAccess\s*:\s*true/.test(body)
        || /minimumTlsVersion\s*:\s*'TLS1_[01]'/.test(body))) {
      findings.push(finding("INFRA-IAC-431",
        `${name}:${block.line} ${res} public blob access or old TLS`,
        res, { line: block.line }));
    }
    if (/networkSecurityGroups/i.test(block.type)) {
      const open = /sourceAddressPrefix\s*:\s*'(\*|Internet|0\.0\.0\.0\/0)'/
        .test(body);
      const ports = [...body.matchAll(
        /destinationPortRange\s*:\s*'(\d{2,5})'/g)]
        .map((x) => Number(x[1]));
      if (open && ports.some((p) => SENSITIVE_PORT_SET.has(p))) {
        findings.push(finding("INFRA-IAC-432",
          `${name}:${block.line} ${res} sensitive port open to internet`,
          res, { line: block.line }));
      }
    }
    if (/Microsoft\.Sql\/servers\/firewallRules/i.test(block.type)
      && /startIpAddress\s*:\s*'0\.0\.0\.0'/.test(body)
      && /endIpAddress\s*:\s*'255\.255\.255\.255'/.test(body)) {
      findings.push(finding("INFRA-IAC-433",
        `${name}:${block.line} ${res} firewall 0.0.0.0-255.255.255.255`,
        res, { line: block.line }));
    }
    if (/Microsoft\.KeyVault\/vaults/i.test(block.type)
      && !/enablePurgeProtection\s*:\s*true/.test(body)) {
      findings.push(finding("INFRA-IAC-434",
        `${name}:${block.line} ${res} enablePurgeProtection not true`,
        res, { line: block.line, verification: "POTENTIAL" }));
    }
  }
  const paramRe =
    /(@secure\(\)\s*)?param\s+([A-Za-z0-9_]+)\s+string\s*=\s*'([^']+)'/g;
  let pm: RegExpExecArray | null;
  while ((pm = paramRe.exec(text)) !== null) {
    if (SECRET_NAME_RE.test(pm[2]) && pm[3]
      && !/example|changeme/i.test(pm[3])) {
      findings.push(finding("INFRA-IAC-435",
        `${name}:${lineOf(text, pm.index)} param ${pm[2]} literal default (redacted)${pm[1] ? "" : ", no @secure()"}`,
        pm[2], { line: lineOf(text, pm.index) }));
    }
  }
  if (!inventory.length) {
    inventory.push("Bicep template (no resource blocks found)");
  }
  return baseAssessment(name, "bicep", findings, inventory,
    ["compiled ARM output, parameter files and deployed state"],
    ["Bicep subset: resource blocks and literal properties; "
     + "expressions/modules are not evaluated or compiled"]);
}

/* ================= CDK / Pulumi construct patterns =================
 * These are programs (TS/Python/Go): pattern checks on construct
 * usage in source text, fixture-tested. Not program execution,
 * not full AST/semantic analysis — labelled as such. */

export function analyzeCdkPulumi(
  name: string, text: string,
): CloudAssessment {
  const findings: CloudFinding[] = [...secretFindings(name, text, "iac")];
  const isPulumi = /@pulumi\/|import pulumi|pulumi_aws|new aws\./.test(text);
  const inventory = [isPulumi
    ? "Pulumi program (construct-pattern checks)"
    : "AWS CDK program (construct-pattern checks)"];
  const lines = text.split(/\r?\n/);
  lines.forEach((line, idx) => {
    const no = idx + 1;
    if (/publicReadAccess\s*:\s*true/.test(line)
      || /blockPublicAccess\s*:\s*BlockPublicAccess\.BLOCK_NONE/.test(line)) {
      findings.push(finding("INFRA-IAC-441",
        `${name}:${no} Bucket public read access`, name, { line: no }));
    }
    const sg = /addIngressRule\(\s*(?:\w+\.)?Peer\.anyIpv4\(\)\s*,\s*(?:\w+\.)?Port\.tcp\((\d+)\)/
      .exec(line);
    if (sg && SENSITIVE_PORT_SET.has(Number(sg[1]))) {
      findings.push(finding("INFRA-IAC-442",
        `${name}:${no} anyIpv4 ingress to sensitive port ${sg[1]}`,
        name, { line: no }));
    }
    if (/acl\s*[:=]\s*["']public-read(-write)?["']/.test(line)) {
      findings.push(finding("INFRA-IAC-443",
        `${name}:${no} bucket acl public-read`, name, { line: no }));
    }
    const envSecret = /(password|secret|api[_-]?key|token|private[_-]?key)\w*\s*[:=]\s*["'][^"']{8,}["']/i
      .exec(line);
    if (envSecret && /(environment|env|variables)/i.test(
      lines.slice(Math.max(0, idx - 3), idx + 1).join("\n"))) {
      findings.push(finding("INFRA-IAC-444",
        `${name}:${no} function environment secret literal (redacted)`,
        name, { line: no }));
    }
  });
  return baseAssessment(name, isPulumi ? "pulumi" : "aws-cdk",
    findings, inventory,
    ["synthesized template, stack state and deployed resources"],
    ["construct-pattern checks on program text only; the program "
     + "is never executed and no full AST/semantic claim is made"]);
}

/* ================= Ansible gaps ================= */

export function analyzeAnsibleInfra(
  name: string, text: string,
): CloudAssessment {
  const base = analyzeAnsible(name, text);
  const extra: CloudFinding[] = [];
  const lines = text.split(/\r?\n/);
  // Task blocks: split on "- name:" boundaries for context checks.
  const tasks: Array<{ start: number; text: string }> = [];
  let current: { start: number; lines: string[] } | null = null;
  lines.forEach((line, idx) => {
    if (/^\s*-\s+name\s*:/.test(line)) {
      if (current) {
        tasks.push({ start: current.start, text: current.lines.join("\n") });
      }
      current = { start: idx + 1, lines: [line] };
    } else if (current) current.lines.push(line);
  });
  const finalTask = current as
    { start: number; lines: string[] } | null;
  if (finalTask) {
    tasks.push({ start: finalTask.start, text: finalTask.lines.join("\n") });
  }
  const taskList = tasks.length
    ? tasks : [{ start: 1, text }];
  for (const task of taskList) {
    const t = task.text;
    if (/become\s*:\s*(yes|true)/i.test(t)
      && /^\s*(shell|command|raw)\s*:.*\{\{/m.test(t)) {
      extra.push(finding("INFRA-IAC-451",
        `${name}:${task.start} become shell/command interpolates a variable`,
        name, { line: task.start }));
    }
    if (/\bget_url\s*:/.test(t) && !/checksum\s*:/.test(t)) {
      extra.push(finding("INFRA-IAC-452",
        `${name}:${task.start} get_url without checksum`, name,
        { line: task.start, verification: "POTENTIAL" }));
    }
    if (/\b(copy|template)\s*:/.test(t)
      && /mode\s*:\s*['"]?0?(777|666)['"]?/.test(t)) {
      extra.push(finding("INFRA-IAC-453",
        `${name}:${task.start} copy/template mode world-writable`,
        name, { line: task.start }));
    }
    if (/ignore_errors\s*:\s*(yes|true)/i.test(t)
      && /(user|group|iptables|ufw|firewalld|selinux|sshd|authorized_key|sudoers)/i
        .test(t)) {
      extra.push(finding("INFRA-IAC-454",
        `${name}:${task.start} ignore_errors on a security task`,
        name, { line: task.start, verification: "POTENTIAL" }));
    }
    if (/allow_unauthenticated\s*:\s*(yes|true)/i.test(t)
      || /dpkg_options\s*:.*force/i.test(t)) {
      extra.push(finding("INFRA-IAC-455",
        `${name}:${task.start} unauthenticated/forced package install`,
        name, { line: task.start }));
    }
    if (/\b(file|template)\s*:/.test(t)
      && /mode\s*:\s*['"]?0?(777|666)['"]?/.test(t)
      && !/\b(copy)\s*:/.test(t)) {
      extra.push(finding("INFRA-IAC-456",
        `${name}:${task.start} file mode world-writable`, name,
        { line: task.start }));
    }
  }
  return mergeAssessment(base, extra,
    ["Phase 56 INFRA-IAC Ansible gap rules; playbooks never executed"]);
}

/* ================= Helm gaps ================= */

export function analyzeHelmInfra(
  name: string, text: string,
): CloudAssessment {
  const baseName = name.toLowerCase().split("/").pop() ?? "";
  const isChart = baseName === "chart.yaml" || baseName === "chart.yml";
  const isTemplate = /\{\{-?/.test(text)
    && /(apiVersion|kind)\s*:/.test(text);
  if (isTemplate && !isChart) {
    const findings: CloudFinding[] = [
      ...secretFindings(name, text, "iac")];
    const checks: Array<[RegExp, string]> = [
      [/privileged\s*:\s*true/, "privileged: true"],
      [/hostNetwork\s*:\s*true/, "hostNetwork: true"],
      [/hostPID\s*:\s*true/, "hostPID: true"],
      [/hostPath\s*:/, "hostPath volume"],
      [/image\s*:\s*\S+:latest\b/, "image :latest"],
      [/runAsUser\s*:\s*0\b/, "runAsUser: 0"],
    ];
    for (const [re, label] of checks) {
      const m = re.exec(text);
      if (m) {
        findings.push(finding("INFRA-IAC-461",
          `${name}:${lineOf(text, m.index)} template hardcodes ${label}`,
          name, { line: lineOf(text, m.index) }));
      }
    }
    return baseAssessment(name, "helm-template", findings,
      ["Helm template (static partial analysis, not rendered)"],
      ["rendered manifests and deploy-time values"],
      ["template placeholders {{ }} are treated as unknown values; "
       + "only literal settings in the template are judged"]);
  }
  const base = analyzeHelmValues(name, text);
  const extra: CloudFinding[] = [];
  let root: Obj = {};
  try {
    const docs = parseYamlDocuments(text);
    if (isObj(docs[0])) root = docs[0];
  } catch { return base; }
  if (isChart) {
    for (const dep of arr(root.dependencies)) {
      if (!isObj(dep)) continue;
      const version = str(dep.version);
      const repo = str(dep.repository);
      const floating = !version || version === "*"
        || /^[>=<~^]/.test(version);
      const unpinnedGit = /^(git@|https?:\/\/.*\.git)/.test(repo)
        && !/#[0-9a-f]{7,40}\b/i.test(repo);
      if (floating || unpinnedGit) {
        extra.push(finding("INFRA-IAC-463",
          `${name}: dependency ${str(dep.name)} version ${version || "(none)"} not pinned`,
          str(dep.name) || name, { verification: "POTENTIAL" }));
      }
    }
    return mergeAssessment(base, extra,
      ["Chart.yaml dependency pinning checked statically"]);
  }
  // values.yaml
  const secCtx = root.securityContext;
  const podSecCtx = root.podSecurityContext;
  const emptyCtx = (v: unknown) =>
    v === undefined || v === null
    || (isObj(v) && Object.keys(v).length === 0);
  if (emptyCtx(secCtx) && emptyCtx(podSecCtx)) {
    extra.push(finding("INFRA-IAC-462",
      `${name}: securityContext/podSecurityContext empty or absent in values`,
      name, { verification: "POTENTIAL" }));
  }
  const service = isObj(root.service) ? root.service : {};
  if (str(service.type) === "LoadBalancer") {
    extra.push(finding("INFRA-IAC-464",
      `${name}: service.type LoadBalancer in values`, name,
      { verification: "POTENTIAL" }));
  }
  const ingress = isObj(root.ingress) ? root.ingress : {};
  if (ingress.enabled === true) {
    const tls = ingress.tls;
    const tlsOff = tls === false || tls === undefined
      || (Array.isArray(tls) && tls.length === 0);
    if (tlsOff) {
      extra.push(finding("INFRA-IAC-465",
        `${name}: ingress enabled without TLS in values`, name,
        { verification: "POTENTIAL" }));
    }
  }
  return mergeAssessment(base, extra,
    ["Phase 56 Helm values gap rules; chart is not rendered"]);
}

/* ================= CI/CD gaps ================= */

export function analyzeGithubWorkflowInfra(
  name: string, text: string,
): CloudAssessment {
  const base = analyzeGithubWorkflow(name, text);
  const extra: CloudFinding[] = [];
  const lines = text.split(/\r?\n/);
  let doc: Obj = {};
  try {
    const docs = parseYamlDocuments(text);
    if (isObj(docs[0])) doc = docs[0];
  } catch { /* line checks below still run */ }
  lines.forEach((line, idx) => {
    const no = idx + 1;
    if (/^\s*-?\s*run\s*:/.test(line)) {
      if (/\$\{\{\s*(github\.event\.|github\.head_ref|inputs\.)/
        .test(line)) {
        extra.push(finding("INFRA-CICD-501",
          `${name}:${no} untrusted context interpolated into run script`,
          name, { line: no }));
      }
    }
    if (/\b(curl\b[^|;&]*\s(-k|--insecure)\b|wget\b[^|;&]*--no-check-certificate|GIT_SSL_NO_VERIFY\s*=\s*(1|true))/
      .test(line)) {
      extra.push(finding("INFRA-CICD-508",
        `${name}:${no} TLS verification disabled in workflow script`,
        name, { line: no }));
    }
  });
  // Block run scripts: lines after `run: |` containing event context.
  let inRunBlock = false;
  let runIndent = 0;
  lines.forEach((line, idx) => {
    const m = /^(\s*)-?\s*run\s*:\s*[|>][+-]?\s*$/.exec(line);
    if (m) { inRunBlock = true; runIndent = m[1].length; return; }
    if (inRunBlock) {
      const indent = line.length - line.trimStart().length;
      if (line.trim() && indent <= runIndent) inRunBlock = false;
      else if (/\$\{\{\s*(github\.event\.|github\.head_ref|inputs\.)/
        .test(line)) {
        extra.push(finding("INFRA-CICD-501",
          `${name}:${idx + 1} untrusted context interpolated into run script`,
          name, { line: idx + 1 }));
      }
    }
  });
  const topPerms = doc.permissions;
  if (isObj(topPerms) && str(topPerms["id-token"]) === "write") {
    extra.push(finding("INFRA-CICD-503",
      `${name}: top-level permissions id-token: write`, name,
      { verification: "POTENTIAL" }));
  }
  const triggers = doc.on ?? doc["true"];
  const triggerText = JSON.stringify(triggers ?? "")
    + (/\bpull_request\b/.test(text) ? " pull_request" : "");
  const jobs = isObj(doc.jobs) ? doc.jobs : {};
  for (const [jobName, job] of Object.entries(jobs)) {
    if (!isObj(job)) continue;
    const res = `job ${jobName}`;
    if (job.permissions === "write-all") {
      extra.push(finding("INFRA-CICD-507",
        `${name}: ${res} permissions: write-all`, res));
    }
    const runsOn = asList(job["runs-on"]).map(str).join(",");
    if (/self-hosted/.test(runsOn)
      && /\bpull_request\b/.test(triggerText)
      && !/pull_request_target/.test(triggerText)) {
      extra.push(finding("INFRA-CICD-504",
        `${name}: ${res} self-hosted runner with pull_request trigger`,
        res, { verification: "POTENTIAL" }));
    }
    if (str(job.uses) && job.secrets === "inherit") {
      extra.push(finding("INFRA-CICD-505",
        `${name}: ${res} reusable workflow with secrets: inherit`, res,
        { verification: "POTENTIAL" }));
    }
    const container = isObj(job.container)
      ? str(job.container.image) : str(job.container);
    if (container && !parseImageRef(container).pinned) {
      extra.push(finding("INFRA-CICD-506",
        `${name}: ${res} container image ${container} unpinned`, res));
    }
    if (isObj(job.services)) {
      for (const [svcName, svc] of Object.entries(job.services)) {
        const image = isObj(svc) ? str(svc.image) : "";
        if (image && !parseImageRef(image).pinned) {
          extra.push(finding("INFRA-CICD-506",
            `${name}: ${res} service ${svcName} image ${image} unpinned`,
            res));
        }
      }
    }
    for (const step of arr(job.steps)) {
      if (!isObj(step)) continue;
      const uses = str(step.uses);
      if (/upload-artifact/.test(uses)) {
        const withObj = isObj(step.with) ? step.with : {};
        const path = str(withObj.path);
        if (/(^|\/|\s)(\.env(\..*)?|credentials|.*\.pem|.*\.key|id_rsa)(\s|$|\/)/im
          .test(path)) {
          extra.push(finding("INFRA-CICD-502",
            `${name}: ${res} upload-artifact path includes sensitive file (path redacted)`,
            res));
        }
      }
    }
  }
  return mergeAssessment(base, extra,
    ["Phase 56 INFRA-CICD gap rules on top of Phase 19 CICD-001…008; "
     + "configuration evidence only, not confirmed compromise"]);
}

export function analyzeGitlabCiInfra(
  name: string, text: string,
): CloudAssessment {
  const base = analyzeGitlabCi(name, text);
  const extra: CloudFinding[] = [];
  let doc: Obj = {};
  try {
    const docs = parseYamlDocuments(text);
    if (isObj(docs[0])) doc = docs[0];
  } catch { /* line checks below */ }
  for (const inc of asList(doc.include)) {
    if (typeof inc === "string"
      && /^https?:\/\//.test(inc)
      && !/[0-9a-f]{40}/i.test(inc)) {
      extra.push(finding("INFRA-CICD-511",
        `${name}: include remote ${inc.split("?")[0]} not pinned`, name,
        { verification: "POTENTIAL" }));
    }
    if (isObj(inc)) {
      if (str(inc.remote)
        && !/[0-9a-f]{40}/i.test(str(inc.remote))) {
        extra.push(finding("INFRA-CICD-511",
          `${name}: include remote not pinned to a commit`, name,
          { verification: "POTENTIAL" }));
      }
      if (str(inc.project) && str(inc.ref)
        && !/^[0-9a-f]{40}$/i.test(str(inc.ref))
        && !/^v?\d+\.\d+\.\d+$/.test(str(inc.ref))) {
        extra.push(finding("INFRA-CICD-511",
          `${name}: include project ref ${str(inc.ref)} is a moving branch`,
          name, { verification: "POTENTIAL" }));
      }
    }
  }
  const reserved = new Set([
    "stages", "variables", "default", "include", "workflow",
    "image", "services", "before_script", "after_script", "cache",
  ]);
  const checkServices = (services: unknown, where: string) => {
    for (const svc of asList(services)) {
      const image = isObj(svc) ? str(svc.name) : str(svc);
      if (image && !parseImageRef(image).pinned) {
        extra.push(finding("INFRA-CICD-512",
          `${name}: ${where} service image ${image} unpinned`, where));
      }
    }
  };
  checkServices(doc.services, "pipeline");
  for (const [jobName, job] of Object.entries(doc)) {
    if (reserved.has(jobName) || !isObj(job)) continue;
    checkServices(job.services, `job ${jobName}`);
    const artifacts = isObj(job.artifacts) ? job.artifacts : {};
    const paths = arr(artifacts.paths).map(str).join("\n");
    if (/(^|\/|\s)(\.env(\..*)?|credentials|.*\.pem|.*\.key|id_rsa)(\s|$|\/)/im
      .test(paths)) {
      extra.push(finding("INFRA-CICD-513",
        `${name}: job ${jobName} artifacts include sensitive file`,
        `job ${jobName}`));
    }
    if (/(sast|secret_detection|dependency_scanning|container_scanning)/i
      .test(jobName) && job.allow_failure === true) {
      extra.push(finding("INFRA-CICD-515",
        `${name}: security job ${jobName} allow_failure: true`,
        `job ${jobName}`, { verification: "POTENTIAL" }));
    }
  }
  text.split(/\r?\n/).forEach((line, idx) => {
    if (/\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b/.test(line)) {
      extra.push(finding("INFRA-CICD-514",
        `${name}:${idx + 1} download piped into shell`, name,
        { line: idx + 1 }));
    }
  });
  return mergeAssessment(base, extra,
    ["Phase 56 INFRA-CICD GitLab gap rules; runner/protected-variable "
     + "settings are NOT_ASSESSED without supplied evidence"]);
}

export function analyzeJenkinsInfra(
  name: string, text: string,
): CloudAssessment {
  const base = analyzeJenkinsfile(name, text);
  const extra: CloudFinding[] = [];
  text.split(/\r?\n/).forEach((line, idx) => {
    const no = idx + 1;
    if (/\bsh\s+"[^"]*\$\{\s*params\./.test(line)
      || /\bsh\s+script\s*:\s*"[^"]*\$\{\s*params\./.test(line)) {
      extra.push(finding("INFRA-CICD-521",
        `${name}:${no} sh interpolates build parameter`, name,
        { line: no }));
    }
    if (/\becho\b.*\$\{?\w*(PASSWORD|SECRET|TOKEN|CREDENTIAL)/i
      .test(line)) {
      extra.push(finding("INFRA-CICD-522",
        `${name}:${no} credential variable echoed (value redacted)`,
        name, { line: no }));
    }
    if (/args\s+['"][^'"]*--privileged/.test(line)
      || /docker\.image\([^)]*\)\.inside\(\s*['"][^'"]*--privileged/
        .test(line)) {
      extra.push(finding("INFRA-CICD-523",
        `${name}:${no} docker agent --privileged`, name, { line: no }));
    }
    if (/\bgit\b.*url\s*:\s*['"]http:\/\//.test(line)
      && /credentialsId/.test(text)) {
      extra.push(finding("INFRA-CICD-524",
        `${name}:${no} git checkout over http with credentials`, name,
        { line: no, verification: "POTENTIAL" }));
    }
  });
  return mergeAssessment(base, extra,
    ["Jenkinsfile Groovy static subset (pattern checks); pipeline "
     + "is never executed"]);
}

/* ================= IAM / cloud JSON gaps ================= */

export function analyzeIamInfra(
  name: string, text: string,
): CloudAssessment {
  const base = analyzeCloudJson(name, text);
  const extra: CloudFinding[] = [];
  let root: Obj = {};
  try {
    const parsed = JSON.parse(text) as unknown;
    if (isObj(parsed)) root = parsed;
  } catch { return base; }
  const statements = asList(root.Statement).filter(isObj);
  let hasSecureTransportDeny = false;
  statements.forEach((st, idx) => {
    const where = `${name} statement ${idx + 1}`;
    const effect = str(st.Effect) || "Allow";
    const conditionText = JSON.stringify(st.Condition ?? {});
    if (effect === "Deny" && /SecureTransport/i.test(conditionText)) {
      hasSecureTransportDeny = true;
    }
    if (effect !== "Allow") return;
    if (asList(st.NotResource).length) {
      extra.push(finding("INFRA-IAM-601",
        `${where}: Allow with NotResource`, name,
        { verification: "POTENTIAL" }));
    }
    if (/0\.0\.0\.0\/0|::\/0/.test(conditionText)
      && /SourceIp|SourceVpc|SourceVpce/i.test(conditionText)) {
      extra.push(finding("INFRA-IAM-602",
        `${where}: condition allows any source IP`, name));
    }
    const actions = asList(st.Action).map(str);
    const principalText = typeof st.Principal === "string"
      ? st.Principal : JSON.stringify(st.Principal ?? "");
    const publicPrincipal = st.Principal === "*"
      || /"\*"/.test(principalText);
    if (publicPrincipal
      && actions.some((a) => /sts:assumerole/i.test(a))) {
      extra.push(finding("INFRA-IAM-603",
        `${where}: sts:AssumeRole with public principal`, name));
    }
    if (publicPrincipal
      && actions.some((a) => /^kms:/i.test(a))) {
      extra.push(finding("INFRA-IAM-608",
        `${where}: KMS actions with public principal`, name));
    }
  });
  const hasPrincipal = statements.some((st) => st.Principal !== undefined);
  if (hasPrincipal && statements.length && !hasSecureTransportDeny
    && statements.some((st) =>
      asList(st.Action).map(str).some((a) => /^s3:/i.test(a)))) {
    extra.push(finding("INFRA-IAM-607",
      `${name}: S3 resource policy without SecureTransport deny`,
      name, { verification: "POTENTIAL" }));
  }
  // Azure role assignments / GCP IAM bindings (static JSON shapes).
  const walk = (node: unknown, path: string, depth: number): void => {
    if (depth > 24) return;
    if (Array.isArray(node)) {
      node.slice(0, 300).forEach((item, i) =>
        walk(item, `${path}[${i}]`, depth + 1));
      return;
    }
    if (!isObj(node)) return;
    const roleName = str(node.roleDefinitionName)
      || str(node.roleDefinitionId);
    const scope = str(node.scope);
    if (/\bOwner\b/i.test(roleName)
      && /^\/subscriptions\/[^/]+$/i.test(scope)) {
      extra.push(finding("INFRA-IAM-604",
        `${name}: Owner role assignment at subscription scope (${path})`,
        path));
    }
    const role = str(node.role);
    if (role === "roles/owner" || role === "roles/editor") {
      extra.push(finding("INFRA-IAM-605",
        `${name}: binding ${role} at ${path}`, path));
    }
    for (const member of arr(node.members).map(str)) {
      if (member === "allUsers" || member === "allAuthenticatedUsers") {
        extra.push(finding("INFRA-IAM-606",
          `${name}: public IAM member ${member} at ${path}`, path));
      }
    }
    for (const [k, v] of Object.entries(node)) {
      walk(v, path ? `${path}.${k}` : k, depth + 1);
    }
  };
  walk(root, "", 0);
  return mergeAssessment(base, extra,
    ["Phase 56 INFRA-IAM gap rules; live IAM state is never queried, "
     + "absent data stays NOT_ASSESSED"]);
}

/* ================= Image manifest / SBOM gaps ================= */

export function analyzeImageManifest(
  name: string, text: string,
): CloudAssessment {
  const findings: CloudFinding[] = [];
  const inventory: string[] = [];
  let root: Obj = {};
  try {
    const parsed = JSON.parse(text) as unknown;
    if (isObj(parsed)) root = parsed;
  } catch {
    return baseAssessment(name, "image-manifest", findings, inventory,
      ["manifest structure (invalid JSON)"], []);
  }
  const mediaType = str(root.mediaType);
  inventory.push(`image manifest ${mediaType || "(no mediaType)"}`);
  const config = isObj(root.config) ? root.config : {};
  const layers = arr(root.layers).filter(isObj);
  const digestRe = /^sha256:[0-9a-f]{64}$/i;
  const missingDigests = layers.filter(
    (l) => !digestRe.test(str(l.digest))).length;
  if (!digestRe.test(str(config.digest)) || missingDigests > 0) {
    findings.push(finding("INFRA-IMG-701",
      `${name}: config/layer digests missing or malformed `
      + `(${missingDigests} layer(s) without sha256 digest)`,
      name, { verification: "POTENTIAL" }));
  }
  const annotations = isObj(root.annotations) ? root.annotations : {};
  const annotationText = JSON.stringify(annotations).toLowerCase();
  if (!/provenance|attestation|slsa/.test(annotationText)
    && !/provenance|attestation/.test(text.toLowerCase())) {
    findings.push(finding("INFRA-IMG-702",
      `${name}: no provenance/attestation metadata in supplied manifest`,
      name, { verification: "POTENTIAL" }));
  }
  if (!/cosign|signature|sigstore/.test(annotationText)
    && !/cosign|signature/.test(text.toLowerCase())) {
    findings.push(finding("INFRA-IMG-703",
      `${name}: no signature annotation in supplied metadata `
      + "(signatures are not verified by this tool)",
      name, { verification: "POTENTIAL" }));
  }
  inventory.push(`${layers.length} layer(s) declared`);
  return baseAssessment(name, "image-manifest", findings, inventory,
    ["image contents and vulnerabilities (supply an SBOM to correlate)",
     "signature validity (not verified offline without trusted keys)"],
    ["manifest read as data only; image is never pulled or executed"]);
}

export function analyzeSbomInfra(
  name: string, text: string, intelStore?: IntelStore,
): CloudAssessment {
  const base = analyzeImageSbom(name, text, intelStore);
  const extra: CloudFinding[] = [];
  const lower = text.toLowerCase();
  if (!/provenance|attestation|slsa/.test(lower)) {
    extra.push(finding("INFRA-IMG-702",
      `${name}: no provenance/attestation metadata in supplied SBOM`,
      name, { verification: "POTENTIAL" }));
  }
  if (!/cosign|signature|sigstore/.test(lower)) {
    extra.push(finding("INFRA-IMG-703",
      `${name}: no signature metadata in supplied SBOM `
      + "(signatures are not verified by this tool)",
      name, { verification: "POTENTIAL" }));
  }
  return mergeAssessment(base, extra,
    ["vulnerability claims require exact component+version matches "
     + "against imported intel; name-only matches stay POTENTIAL"]);
}

/* ================= Dispatch & project analysis ================= */

export type InfraFormat =
  | "dockerfile" | "dockerignore" | "compose" | "kubernetes"
  | "terraform" | "tfvars" | "cloudformation" | "bicep"
  | "aws-cdk" | "pulumi" | "ansible" | "helm"
  | "github-actions" | "gitlab-ci" | "jenkins"
  | "iam-json" | "image-manifest" | "sbom" | "cloud-json"
  | "unknown";

export function detectInfraFormat(
  name: string, text: string,
): InfraFormat {
  const lower = name.toLowerCase();
  const base = lower.split("/").pop() ?? "";
  if (base === ".dockerignore") return "dockerignore";
  if (/\.tfvars(\.json)?$/.test(base)) return "tfvars";
  if (/\.tf$/.test(base)) return "terraform";
  if (/\.bicep$/.test(base)) return "bicep";
  if (base === "jenkinsfile" || /\.jenkinsfile$/.test(base)) {
    return "jenkins";
  }
  if (base === ".gitlab-ci.yml" || base === ".gitlab-ci.yaml"
    || /(^|\/)\.gitlab\/ci\//.test(lower)) return "gitlab-ci";
  if (/(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(lower)) {
    return "github-actions";
  }
  if (/(^|\/)templates\/[^/]+\.ya?ml$/.test(lower)
    || base === "chart.yaml" || base === "chart.yml") return "helm";
  if (/^(docker-)?compose\.(ya?ml|json)$/.test(base)
    || /\.compose\.ya?ml$/.test(base)) return "compose";
  if (base === "dockerfile" || base.startsWith("dockerfile.")
    || base.endsWith(".dockerfile")) return "dockerfile";
  const head = text.slice(0, 4000);
  if (/aws-cdk-lib|from aws_cdk|import aws_cdk/.test(head)) {
    return "aws-cdk";
  }
  if (/@pulumi\/|import pulumi|pulumi_aws/.test(head)) return "pulumi";
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (isObj(parsed)) {
        if (str(parsed.bomFormat) === "CycloneDX"
          || str(parsed.spdxVersion)) return "sbom";
        if (/manifest/.test(str(parsed.mediaType))
          || (isObj(parsed.config) && Array.isArray(parsed.layers))) {
          return "image-manifest";
        }
        if (isObj(parsed.Resources) || parsed.AWSTemplateFormatVersion) {
          return "cloudformation";
        }
        if (Array.isArray(parsed.Statement)
          || Array.isArray(parsed.bindings)
          || parsed.roleDefinitionName !== undefined
          || parsed.roleDefinitionId !== undefined
          || (typeof parsed.role === "string"
            && Array.isArray(parsed.members))) return "iam-json";
        if (Array.isArray(parsed.services)
          || isObj(parsed.services)) return "compose";
      }
    } catch { /* fall through */ }
    return "cloud-json";
  }
  if (/AWSTemplateFormatVersion\s*:|^\s*Resources\s*:/m.test(head)
    && /AWS::/.test(text)) return "cloudformation";
  if (/^(FROM|ARG|RUN|COPY|ENTRYPOINT)\s/m.test(head)
    && !/apiVersion\s*:/.test(head)) return "dockerfile";
  if (/^\s*(hosts|tasks|roles|become)\s*:/m.test(head)
    || /ansible\.builtin\./.test(head)) return "ansible";
  if (/(^|\n)\s*(jobs|on)\s*:/.test(head)
    && /(runs-on|uses\s*:|actions\/)/.test(text)) {
    return "github-actions";
  }
  if (/(^|\n)stages\s*:/.test(head) || /(^|\n)\.pre\s*:/.test(head)) {
    return "gitlab-ci";
  }
  if (/apiVersion\s*:/.test(head) && /kind\s*:/.test(head)) {
    return "kubernetes";
  }
  if (/^\s*(resource|provider|module|variable|output|locals|terraform)\s+["{]/m
    .test(head)) return "terraform";
  if (/^resource\s+\w+\s+'Microsoft\./m.test(head)) return "bicep";
  if (/pipeline\s*\{/.test(head) && /agent\s+/.test(head)) {
    return "jenkins";
  }
  if (/(replicaCount|imagePullSecrets|serviceAccount|ingress|autoscaling|securityContext|podSecurityContext)\s*:/
    .test(head) && !/apiVersion\s*:/.test(head)) return "helm";
  return "unknown";
}

export function analyzeInfraText(
  name: string, text: string, intelStore?: IntelStore,
): CloudAssessment {
  const bounded = text.slice(0, CLOUD_LIMITS.maxTextBytes);
  const format = detectInfraFormat(name, bounded);
  let assessment: CloudAssessment;
  switch (format) {
    case "dockerfile":
      assessment = analyzeDockerfileInfra(name, bounded);
      break;
    case "dockerignore":
      assessment = analyzeDockerignore(name, bounded);
      break;
    case "compose":
      assessment = analyzeComposeInfra(name, bounded);
      break;
    case "kubernetes":
      assessment = analyzeKubernetesInfra(name, bounded);
      break;
    case "terraform":
      assessment = analyzeTerraformInfra(name, bounded);
      break;
    case "tfvars":
      assessment = analyzeTfvars(name, bounded);
      break;
    case "cloudformation":
      assessment = analyzeCloudFormationInfra(name, bounded);
      break;
    case "bicep":
      assessment = analyzeBicep(name, bounded);
      break;
    case "aws-cdk":
    case "pulumi":
      assessment = analyzeCdkPulumi(name, bounded);
      break;
    case "ansible":
      assessment = analyzeAnsibleInfra(name, bounded);
      break;
    case "helm":
      assessment = analyzeHelmInfra(name, bounded);
      break;
    case "github-actions":
      assessment = analyzeGithubWorkflowInfra(name, bounded);
      break;
    case "gitlab-ci":
      assessment = analyzeGitlabCiInfra(name, bounded);
      break;
    case "jenkins":
      assessment = analyzeJenkinsInfra(name, bounded);
      break;
    case "iam-json":
      assessment = analyzeIamInfra(name, bounded);
      break;
    case "image-manifest":
      assessment = analyzeImageManifest(name, bounded);
      break;
    case "sbom":
      assessment = analyzeSbomInfra(name, bounded, intelStore);
      break;
    default:
      assessment = analyzeCloudText(name, bounded, intelStore);
      break;
  }
  if (text.length > CLOUD_LIMITS.maxTextBytes) {
    assessment = mergeAssessment(assessment, [], [
      `input truncated at ${CLOUD_LIMITS.maxTextBytes} bytes; `
      + "the remainder was NOT_ASSESSED",
    ]);
  }
  return assessment;
}

export interface InfraProjectResult {
  files: Array<{ name: string; format: InfraFormat;
    assessment: CloudAssessment }>;
  findings: CloudFinding[];
  riskScore: number;
  riskCounts: Record<Severity, number>;
  notes: string[];
}

export function analyzeInfraProject(
  inputs: Array<{ name: string; text: string }>,
  intelStore?: IntelStore,
): InfraProjectResult {
  const bounded = inputs.slice(0, 200);
  const tfvarsText = bounded
    .filter((f) => detectInfraFormat(f.name, f.text) === "tfvars")
    .map((f) => f.text).join("\n") || undefined;
  const hasDockerfile = bounded.some(
    (f) => detectInfraFormat(f.name, f.text) === "dockerfile");
  const hasDockerignore = bounded.some(
    (f) => detectInfraFormat(f.name, f.text) === "dockerignore");
  const files = bounded.map((input) => {
    const format = detectInfraFormat(input.name, input.text);
    const assessment = format === "terraform"
      ? analyzeTerraformInfra(input.name, input.text, tfvarsText)
      : analyzeInfraText(input.name, input.text, intelStore);
    return { name: input.name, format, assessment };
  });
  const findings: CloudFinding[] = [];
  const seen = new Set<string>();
  for (const file of files) {
    for (const f of file.assessment.findings) {
      const key = `${f.id}|${f.evidence}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push(f);
    }
  }
  if (hasDockerfile && !hasDockerignore) {
    findings.push(finding("INFRA-DKR-201",
      "project contains a Dockerfile but no .dockerignore",
      "project", { verification: "POTENTIAL" }));
  }
  const severityCounts: Record<Severity, number> = {
    CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0,
  };
  for (const f of findings) severityCounts[f.severity]++;
  const riskScore = Math.min(100,
    severityCounts.CRITICAL * 25 + severityCounts.HIGH * 12
    + severityCounts.MEDIUM * 5 + severityCounts.LOW * 2);
  return {
    files,
    findings: findings.slice(0, CLOUD_LIMITS.maxFindings),
    riskScore,
    riskCounts: severityCounts,
    notes: [
      `${files.length} file(s) analyzed locally; nothing was executed, `
      + "deployed or connected to.",
      ...(inputs.length > 200
        ? [`project truncated to 200 files of ${inputs.length}`] : []),
    ],
  };
}

/* ================= Reports ================= */

export function infraRiskScore(assessment: CloudAssessment): number {
  const c = assessment.riskCounts;
  return Math.min(100, c.CRITICAL * 25 + c.HIGH * 12
    + c.MEDIUM * 5 + c.LOW * 2);
}

function infraFindingRow(f: CloudFinding, fileName: string) {
  const rule = INFRA_RULE_MAP.get(f.id);
  return {
    id: f.id,
    file: fileName,
    line: f.line ?? null,
    severity: f.severity,
    confidence: f.verification,
    confidenceScore: f.confidence,
    cwe: f.cwe ?? rule?.cwe ?? null,
    affectedResource: f.resource,
    evidence: f.evidence,
    risk: f.explanation.en,
    riskBn: f.explanation.bn,
    remediation: f.remediation.en,
    remediationBn: f.remediation.bn,
    framework: (rule?.framework ?? f.framework).join("; "),
    intelSource: null,
    intelFreshness: null,
  };
}

export function infraReportJson(
  name: string, assessment: CloudAssessment,
): string {
  return JSON.stringify({
    tool: "SafePhone BD Advanced Configuration & Infrastructure "
      + "Security Analyzer",
    version: INFRA_ANALYZER_VERSION,
    generatedAt: new Date().toISOString(),
    file: name,
    kind: assessment.format,
    riskScore: infraRiskScore(assessment),
    severityCounts: assessment.riskCounts,
    inventory: assessment.inventory,
    findings: assessment.findings.map((f) => infraFindingRow(f, name)),
    notAssessed: assessment.notAssessed,
    notes: assessment.notes,
    limitations: INFRA_LIMITATIONS,
    newRuleCount: INFRA_RULES.length,
  }, null, 2);
}

const SARIF_LEVEL: Record<Severity, string> = {
  CRITICAL: "error", HIGH: "error", MEDIUM: "warning",
  LOW: "note", INFO: "none",
};

export function infraReportSarif(
  name: string, assessment: CloudAssessment,
): string {
  const usedIds = [...new Set(assessment.findings.map((f) => f.id))];
  const rules = usedIds.map((id) => {
    const rule = INFRA_RULE_MAP.get(id);
    return {
      id,
      name: (rule?.name.en ?? id).replace(/[^A-Za-z0-9]/g, ""),
      shortDescription: { text: rule?.name.en ?? id },
      fullDescription: {
        text: rule?.explanation.en ?? "Infrastructure security finding",
      },
      help: { text: rule?.remediation.en
        ?? "Review the evidence and apply least privilege." },
      properties: {
        tags: ["security", "infrastructure",
          ...(rule?.cwe ? [rule.cwe] : [])],
        "security-severity": String(
          { CRITICAL: 9.5, HIGH: 8, MEDIUM: 5.5, LOW: 3, INFO: 1 }[
            rule?.severity ?? "MEDIUM"]),
      },
    };
  });
  const results = assessment.findings.map((f) => ({
    ruleId: f.id,
    level: SARIF_LEVEL[f.severity],
    message: {
      text: `${f.id} ${f.severity} (${f.verification}): `
        + `${f.evidence} — ${f.remediation.en}`,
    },
    locations: [{
      physicalLocation: {
        artifactLocation: { uri: name },
        ...(f.line ? { region: { startLine: f.line } } : {}),
      },
    }],
    properties: {
      severity: f.severity,
      confidence: f.verification,
    confidenceScore: f.confidence,
      cwe: f.cwe ?? INFRA_RULE_MAP.get(f.id)?.cwe ?? null,
      affectedResource: f.resource,
    },
  }));
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "SafePhone BD Infrastructure Security Analyzer",
          version: INFRA_ANALYZER_VERSION,
          informationUri: "https://darkibrahim193-tech.github.io/",
          rules,
        },
      },
      results,
      properties: {
        file: name,
        riskScore: infraRiskScore(assessment),
        notAssessed: assessment.notAssessed,
        limitations: INFRA_LIMITATIONS,
      },
    }],
  }, null, 2);
}

function csvCell(value: unknown): string {
  const s = String(value ?? "");
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function infraReportCsv(assessment: CloudAssessment): string {
  const header = [
    "id", "file", "line", "severity", "confidence", "cwe",
    "affected_resource", "evidence", "risk", "remediation",
    "framework", "intel_source", "intel_freshness",
  ];
  const rows = assessment.findings.map((f) => {
    const row = infraFindingRow(f, assessment.name);
    return [
      row.id, row.file, row.line ?? "", row.severity, row.confidence,
      row.cwe ?? "", row.affectedResource, row.evidence, row.risk,
      row.remediation, row.framework ?? "", row.intelSource ?? "",
      row.intelFreshness ?? "",
    ].map(csvCell).join(",");
  });
  return [header.join(","), ...rows].join("\n") + "\n";
}

function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

export function infraReportHtml(
  name: string, assessment: CloudAssessment,
): string {
  const rows = assessment.findings.map((f) => {
    const row = infraFindingRow(f, assessment.name);
    return `<tr><td>${escapeHtml(row.id)}</td>`
      + `<td>${escapeHtml(row.file)}${row.line ? `:${row.line}` : ""}</td>`
      + `<td>${escapeHtml(row.severity)}</td>`
      + `<td>${escapeHtml(row.confidence)}</td>`
      + `<td>${escapeHtml(row.cwe ?? "—")}</td>`
      + `<td>${escapeHtml(row.affectedResource)}</td>`
      + `<td>${escapeHtml(row.evidence)}</td>`
      + `<td>${escapeHtml(row.remediation)}</td></tr>`;
  }).join("\n");
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SafePhone BD Infrastructure Report — ${escapeHtml(name)}</title>
<style>body{font-family:system-ui,sans-serif;background:#0b0b10;color:#f2f2f5;margin:0;padding:20px}
h1{font-size:20px}.card{background:#15151d;border:1px solid #e1062c55;border-radius:12px;padding:14px;margin:12px 0}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{border-bottom:1px solid #333;padding:6px;text-align:left;vertical-align:top}
.muted{color:#aaa}</style></head><body>
<h1>SafePhone BD — Infrastructure Security Report</h1>
<p class="muted">File: ${escapeHtml(name)} · Kind: ${escapeHtml(assessment.format)}
· Risk score: ${infraRiskScore(assessment)}/100 · Analyzer ${INFRA_ANALYZER_VERSION}</p>
<div class="card"><strong>Severity:</strong>
CRITICAL ${assessment.riskCounts.CRITICAL} ·
HIGH ${assessment.riskCounts.HIGH} ·
MEDIUM ${assessment.riskCounts.MEDIUM} ·
LOW ${assessment.riskCounts.LOW} ·
INFO ${assessment.riskCounts.INFO}</div>
<div class="card"><table><thead><tr><th>ID</th><th>Location</th>
<th>Severity</th><th>Confidence</th><th>CWE</th><th>Resource</th>
<th>Evidence (redacted)</th><th>Remediation</th></tr></thead>
<tbody>${rows || '<tr><td colspan="8">No findings in supplied configuration.</td></tr>'}
</tbody></table></div>
<div class="card"><strong>Not assessed</strong><ul>${
    assessment.notAssessed.map((n) => `<li>${escapeHtml(n)}</li>`).join("")
  }</ul><strong>Limitations</strong><ul>${
    INFRA_LIMITATIONS.map((n) => `<li>${escapeHtml(n)}</li>`).join("")
  }</ul></div>
<p class="muted">Static local analysis only — nothing was executed,
deployed or connected to. Secrets are redacted.</p>
</body></html>`;
}

/* Zero-dependency PDF 1.4 writer (same approach as Phase 45+). */
export function infraReportPdf(
  name: string, assessment: CloudAssessment,
): Uint8Array {
  const lines: string[] = [
    "SafePhone BD - Infrastructure Security Report",
    `File: ${name}  Kind: ${assessment.format}  `
      + `Risk: ${infraRiskScore(assessment)}/100`,
    `CRITICAL ${assessment.riskCounts.CRITICAL}  `
      + `HIGH ${assessment.riskCounts.HIGH}  `
      + `MEDIUM ${assessment.riskCounts.MEDIUM}  `
      + `LOW ${assessment.riskCounts.LOW}  `
      + `INFO ${assessment.riskCounts.INFO}`,
    "",
  ];
  for (const f of assessment.findings.slice(0, 200)) {
    const row = infraFindingRow(f, assessment.name);
    lines.push(`${row.id} [${row.severity}/${row.confidence}] `
      + `${row.file}${row.line ? `:${row.line}` : ""} ${row.cwe ?? ""}`);
    lines.push(`  Resource: ${row.affectedResource}`);
    lines.push(`  Evidence: ${row.evidence.slice(0, 150)}`);
    lines.push(`  Fix: ${row.remediation.slice(0, 150)}`);
  }
  if (!assessment.findings.length) {
    lines.push("No findings in supplied configuration.");
  }
  lines.push("", "Not assessed:");
  for (const n of assessment.notAssessed) lines.push(`- ${n}`);
  lines.push("", "Static local analysis only. Secrets redacted.");
  const wrapped: string[] = [];
  for (const line of lines) {
    let rest = line.replace(/[^\x20-\x7E]/g, "?");
    while (rest.length > 105) {
      wrapped.push(rest.slice(0, 105));
      rest = `  ${rest.slice(105)}`;
    }
    wrapped.push(rest);
  }
  const pages: string[][] = [];
  for (let i = 0; i < wrapped.length; i += 46) {
    pages.push(wrapped.slice(i, i + 46));
  }
  if (!pages.length) pages.push(["(empty report)"]);
  const objects: string[] = [];
  const pageIds: number[] = [];
  const fontId = 3 + pages.length * 2;
  pages.forEach((pageLines, pageIndex) => {
    const contentId = 3 + pageIndex * 2;
    const pageId = contentId + 1;
    pageIds.push(pageId);
    const stream = ["BT /F1 9 Tf 40 800 Td 13 TL",
      ...pageLines.map((l) =>
        `(${l.replace(/\\/g, "\\\\").replace(/\(/g, "\\(")
          .replace(/\)/g, "\\)")}) Tj T*`),
      "ET"].join("\n");
    objects[contentId] =
      `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`;
    objects[pageId] = `<< /Type /Page /Parent 2 0 R `
      + `/MediaBox [0 0 595 842] /Contents ${contentId} 0 R `
      + `/Resources << /Font << /F1 ${fontId} 0 R >> >> >>`;
  });
  objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
  objects[2] = `<< /Type /Pages /Kids [${
    pageIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${pages.length} >>`;
  objects[fontId] = "<< /Type /Font /Subtype /Type1 "
    + "/BaseFont /Helvetica >>";
  let pdf = "%PDF-1.4\n";
  const offsets: number[] = [0];
  for (let id = 1; id <= fontId; id++) {
    offsets[id] = pdf.length;
    pdf += `${id} 0 obj\n${objects[id] ?? "<<>>"}\nendobj\n`;
  }
  const xref = pdf.length;
  pdf += `xref\n0 ${fontId + 1}\n0000000000 65535 f \n`;
  for (let id = 1; id <= fontId; id++) {
    pdf += `${String(offsets[id]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${fontId + 1} /Root 1 0 R >>\n`
    + `startxref\n${xref}\n%%EOF`;
  return new TextEncoder().encode(pdf);
}

export function benchmarkInfra(
  inputs: Array<{ name: string; text: string }>,
): { files: number; loc: number; findings: number; ms: number } {
  const start = Date.now();
  const result = analyzeInfraProject(inputs);
  const ms = Date.now() - start;
  return {
    files: inputs.length,
    loc: inputs.reduce((sum, f) => sum + f.text.split("\n").length, 0),
    findings: result.findings.length,
    ms,
  };
}
