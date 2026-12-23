/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 56 — Advanced Configuration & Infrastructure Security
// Analyzer tests. Extension of Phase 29 (85 CLD rules preserved):
// every new INFRA rule gets a positive fixture (must flag) and a
// safe fixture (must NOT flag that rule). Fixtures are analyzed
// statically only: nothing is executed, deployed, pulled or
// connected to. Secret fixture values are fake and asserted
// absent from findings and every report format.
import { readFileSync } from "node:fs";
import {
  INFRA_RULES, INFRA_RULE_MAP, INFRA_LIMITATIONS,
  INFRA_ANALYZER_VERSION, analyzeInfraText, analyzeInfraProject,
  detectInfraFormat, parseHcl, evalHclExpr, hclContext,
  infraReportJson, infraReportSarif, infraReportCsv,
  infraReportHtml, infraReportPdf, benchmarkInfra,
} from "./dist/infra.js";
import {
  analyzeCloudText, parseYamlDocuments, parseYamlDocumentsDetailed,
} from "./dist/cloud.js";
import { UI2 } from "./dist/i18n-ui.js";

let pass = 0;
let fail = 0;
const failures = [];
function check(name, condition, detail = "") {
  if (condition) { pass++; }
  else { fail++; failures.push(`${name}${detail ? ` — ${detail}` : ""}`); }
}
const S = (...lines) => lines.join("\n");
const SECRET = "fixture-secret-value-9f8e7d";
const DIGEST = `sha256:${"a".repeat(64)}`;

// Hardened compose service; variants break exactly one control.
function compose(svcExtra = "", top = "", omit = []) {
  const lines = ["services:", "  app:", "    image: nginx:1.25"];
  if (!omit.includes("read_only")) lines.push("    read_only: true");
  if (!omit.includes("cap_drop")) lines.push("    cap_drop: [ALL]");
  if (!omit.includes("limits")) {
    lines.push("    deploy:", "      resources:",
      '        limits: {cpus: "0.5", memory: 256M}');
  }
  if (svcExtra) lines.push(svcExtra);
  if (top) lines.push(top);
  return lines.join("\n");
}
// Hardened Pod; variants break exactly one control.
function pod(opts = {}) {
  const meta = opts.namespace === null
    ? ["metadata:", "  name: app"]
    : ["metadata:", "  name: app",
      `  namespace: ${opts.namespace ?? "prod"}`];
  const spec = ["spec:"];
  if (opts.sa !== null) {
    spec.push(`  serviceAccountName: ${opts.sa ?? "app"}`);
  }
  if (opts.automount !== null) {
    spec.push(`  automountServiceAccountToken: ${opts.automount ?? "false"}`);
  }
  if (opts.specExtra) spec.push(opts.specExtra);
  spec.push("  containers:", "  - name: app",
    `    image: ${opts.image ?? `nginx:1.25@${DIGEST}`}`);
  if (opts.pullPolicy) {
    spec.push(`    imagePullPolicy: ${opts.pullPolicy}`);
  }
  if (!opts.noSecurityContext) {
    spec.push("    securityContext:",
      "      runAsNonRoot: true",
      "      allowPrivilegeEscalation: false",
      "      readOnlyRootFilesystem: true",
      "      capabilities:",
      `        drop: [${opts.drop ?? "ALL"}]`);
  }
  if (!opts.noRequests) {
    spec.push("    resources:",
      "      requests: {cpu: 100m, memory: 128Mi}",
      "      limits: {cpu: 500m, memory: 512Mi}");
  }
  if (!opts.noProbes) {
    spec.push("    livenessProbe:",
      "      httpGet: {path: /healthz, port: 8080}",
      "    readinessProbe:",
      "      httpGet: {path: /ready, port: 8080}");
  }
  if (opts.containerExtra) spec.push(opts.containerExtra);
  return S("apiVersion: v1", "kind: Pod", ...meta, ...spec);
}
const dockerfile = (body) =>
  S("FROM node:20.11.1-alpine", body, "USER node");
const gha = (jobBody, top = "") => S(
  "name: ci", "on: push", top, "jobs:", "  build:",
  "    runs-on: ubuntu-latest", jobBody);
const tf = (body) => body;
const cfn = (resources) => S(
  'AWSTemplateFormatVersion: "2010-09-09"', "Resources:", resources);

// [ruleId, vulnerableFiles, safeFiles]; files = [[name, text], ...]
const F = (name, text) => [[name, text]];
const FIXTURES = [
  ["INFRA-DKR-201",
    F("Dockerfile", dockerfile("COPY src ./src")),
    [["Dockerfile", dockerfile("COPY src ./src")],
     [".dockerignore", S(".env", ".git", "node_modules")]]],
  ["INFRA-DKR-202",
    F(".dockerignore", "node_modules\n"),
    F(".dockerignore", S(".env", ".git", "node_modules"))],
  ["INFRA-DKR-203",
    F("Dockerfile", dockerfile("COPY . .")),
    F("Dockerfile", dockerfile("COPY src ./src"))],
  ["INFRA-DKR-204",
    F("Dockerfile", dockerfile("COPY .env ./.env")),
    F("Dockerfile", dockerfile("COPY app.py ./app.py"))],
  ["INFRA-DKR-205",
    F("Dockerfile", dockerfile("RUN apt-get install -y curl")),
    F("Dockerfile", dockerfile(
      "RUN apt-get update && apt-get install -y curl=7.88.1-10"
      + " && rm -rf /var/lib/apt/lists/*"))],
  ["INFRA-DKR-206",
    F("Dockerfile", dockerfile("RUN pip install flask")),
    F("Dockerfile", dockerfile("RUN pip install flask==3.0.0"))],
  ["INFRA-DKR-207",
    F("Dockerfile", dockerfile("RUN curl -k https://example.com/i.sh -o /tmp/i.sh")),
    F("Dockerfile", dockerfile("RUN curl -fsSL https://example.com/i.sh -o /tmp/i.sh"))],
  ["INFRA-DKR-208",
    F("Dockerfile", dockerfile("RUN chmod u+s /usr/local/bin/app")),
    F("Dockerfile", dockerfile("RUN chmod 755 /usr/local/bin/app"))],
  ["INFRA-DKR-209",
    F("Dockerfile", dockerfile("ENV NODE_TLS_REJECT_UNAUTHORIZED=0")),
    F("Dockerfile", dockerfile("ENV NODE_TLS_REJECT_UNAUTHORIZED=1"))],
  ["INFRA-DKR-210",
    F("Dockerfile", dockerfile("ADD app.tar.gz /opt/app")),
    F("Dockerfile", dockerfile("COPY app.tar.gz /opt/app"))],
  ["INFRA-DKR-211",
    F("compose.yaml", compose("    env_file: [.env]")),
    F("compose.yaml", compose("    env_file: [config.env]"))],
  ["INFRA-DKR-212",
    F("compose.yaml", compose("", S("secrets:", "  db_pass:",
      `    content: ${SECRET}`))),
    F("compose.yaml", compose("", S("secrets:", "  db_pass:",
      "    external: true")))],
  ["INFRA-DKR-213",
    F("compose.yaml", compose("", "", ["limits"])),
    F("compose.yaml", compose())],
  ["INFRA-DKR-214",
    F("compose.yaml", compose(S("    build:", "      context: .",
      "      args:", `        API_KEY: ${SECRET}`))),
    F("compose.yaml", compose(S("    build:", "      context: .",
      "      args:", "        API_KEY: ${API_KEY}")))],
  ["INFRA-DKR-215",
    F("compose.yaml", compose(S("    build:",
      "      context: https://github.com/example/app.git"))),
    F("compose.yaml", compose(S("    build:",
      "      context: https://github.com/example/app.git#a1b2c3d")))],
  ["INFRA-DKR-216",
    F("compose.yaml", compose("    volumes: [/home/user/.ssh:/root/.ssh]")),
    F("compose.yaml", compose("    volumes: [/home/user/.ssh:/root/.ssh:ro]"))],
  ["INFRA-DKR-217",
    F("compose.yaml", compose("    network_mode: service:db")),
    F("compose.yaml", compose("    network_mode: bridge"))],
  ["INFRA-DKR-218",
    F("compose.yaml", compose("    sysctls: [net.ipv4.ip_forward=1]")),
    F("compose.yaml", compose("    sysctls: [net.ipv4.tcp_keepalive_time=600]"))],
  ["INFRA-DKR-219",
    F("compose.yaml", compose("", "", ["read_only"])),
    F("compose.yaml", compose())],
  ["INFRA-DKR-220",
    F("compose.yaml", compose("", "", ["cap_drop"])),
    F("compose.yaml", compose())],
  ["INFRA-K8S-301",
    F("pod.yaml", pod({ drop: "NET_RAW" })),
    F("pod.yaml", pod())],
  ["INFRA-K8S-302",
    F("pod.yaml", pod({ sa: null, automount: null })),
    F("pod.yaml", pod({ sa: null, automount: "false" }))],
  ["INFRA-K8S-303",
    F("pod.yaml", pod({ namespace: null })),
    F("pod.yaml", pod())],
  ["INFRA-K8S-304",
    F("pod.yaml", pod({ sa: "default" })),
    F("pod.yaml", pod())],
  ["INFRA-K8S-305",
    F("pod.yaml", pod({ image: "nginx:1.25", pullPolicy: "IfNotPresent" })),
    F("pod.yaml", pod({ pullPolicy: "IfNotPresent" }))],
  ["INFRA-K8S-306",
    F("pod.yaml", pod({ noRequests: true })),
    F("pod.yaml", pod())],
  ["INFRA-K8S-307",
    F("pod.yaml", pod({ noProbes: true })),
    F("pod.yaml", pod())],
  ["INFRA-K8S-308",
    F("ingress.yaml", S("apiVersion: networking.k8s.io/v1", "kind: Ingress",
      "metadata: {name: web, namespace: prod}", "spec:", "  rules:",
      '  - host: "*.example.com"')),
    F("ingress.yaml", S("apiVersion: networking.k8s.io/v1", "kind: Ingress",
      "metadata: {name: web, namespace: prod}", "spec:", "  rules:",
      "  - host: app.example.com"))],
  ["INFRA-K8S-309",
    F("ingress.yaml", S("apiVersion: networking.k8s.io/v1", "kind: Ingress",
      "metadata: {name: web, namespace: prod}", "spec:", "  rules:",
      "  - http:", "      paths: []")),
    F("ingress.yaml", S("apiVersion: networking.k8s.io/v1", "kind: Ingress",
      "metadata: {name: web, namespace: prod}", "spec:", "  rules:",
      "  - host: app.example.com"))],
  ["INFRA-K8S-310",
    F("configmap.yaml", S("apiVersion: v1", "kind: ConfigMap",
      "metadata: {name: cfg, namespace: prod}", "data:",
      `  api_key: ${SECRET}`)),
    F("configmap.yaml", S("apiVersion: v1", "kind: ConfigMap",
      "metadata: {name: cfg, namespace: prod}", "data:",
      "  log_level: info"))],
  ["INFRA-K8S-311",
    F("namespace.yaml", S("apiVersion: v1", "kind: Namespace",
      "metadata:", "  name: prod")),
    F("namespace.yaml", S("apiVersion: v1", "kind: Namespace",
      "metadata:", "  name: prod", "  labels:",
      "    pod-security.kubernetes.io/enforce: restricted"))],
  ["INFRA-K8S-312",
    F("pod.yaml", pod({ specExtra: S("  securityContext:",
      "    seccompProfile: {type: Unconfined}") })),
    F("pod.yaml", pod({ specExtra: S("  securityContext:",
      "    seccompProfile: {type: RuntimeDefault}") }))],
  ["INFRA-K8S-313",
    F("pod.yaml", pod({ specExtra: S("  hostAliases:",
      '  - ip: "10.0.0.5"', "    hostnames: [internal.example.com]") })),
    F("pod.yaml", pod())],
  ["INFRA-K8S-314",
    F("pod.yaml", pod({ specExtra: "  shareProcessNamespace: true" })),
    F("pod.yaml", pod({ specExtra: "  shareProcessNamespace: false" }))],
  ["INFRA-K8S-315",
    F("pod.yaml", pod({ containerExtra: S("    ports:",
      "    - containerPort: 8080", "      hostPort: 8080") })),
    F("pod.yaml", pod({ containerExtra: S("    ports:",
      "    - containerPort: 8080") }))],
  ["INFRA-K8S-316",
    F("pod.yaml", pod({ specExtra: S("  volumes:", "  - name: token",
      "    projected:", "      sources:",
      "      - serviceAccountToken:",
      "          expirationSeconds: 604800") })),
    F("pod.yaml", pod({ specExtra: S("  volumes:", "  - name: token",
      "    projected:", "      sources:",
      "      - serviceAccountToken:",
      "          expirationSeconds: 3600") }))],
  ["INFRA-K8S-317",
    F("pod.yaml", pod({ specExtra: S("  securityContext:",
      "    sysctls:", "    - name: kernel.shm_rmid_forced",
      '      value: "1"') })),
    F("pod.yaml", pod({ specExtra: S("  securityContext:",
      "    sysctls:", "    - name: net.ipv4.tcp_keepalive_time",
      '      value: "600"') }))],
  ["INFRA-K8S-318",
    F("service.yaml", S("apiVersion: v1", "kind: Service",
      "metadata: {name: ext, namespace: prod}", "spec:",
      "  type: ExternalName", "  externalName: db.example.com")),
    F("service.yaml", S("apiVersion: v1", "kind: Service",
      "metadata: {name: web, namespace: prod}", "spec:",
      "  type: ClusterIP"))],
  ["INFRA-IAC-401",
    F("main.tf", tf(S('module "vpc" {',
      '  source = "terraform-aws-modules/vpc/aws"', "}"))),
    F("main.tf", tf(S('module "vpc" {',
      '  source = "terraform-aws-modules/vpc/aws"',
      '  version = "5.0.0"', "}")))],
  ["INFRA-IAC-402",
    F("main.tf", tf(S("terraform {", '  backend "s3" {',
      '    bucket = "state"', "  }", "}"))),
    F("main.tf", tf(S("terraform {", '  backend "s3" {',
      '    bucket = "state"', "    encrypt = true",
      '    dynamodb_table = "locks"', "  }", "}")))],
  ["INFRA-IAC-403",
    F("main.tf", tf(S('provider "aws" {', '  region = "eu-west-1"',
      `  access_key = "${SECRET}"`, "}"))),
    F("main.tf", tf(S('provider "aws" {', '  region = "eu-west-1"', "}")))],
  ["INFRA-IAC-404",
    F("main.tf", tf('resource "aws_s3_bucket" "data" {}')),
    F("main.tf", tf(S('resource "aws_s3_bucket" "data" {}',
      'resource "aws_s3_bucket_public_access_block" "data" {',
      "  block_public_acls = true", "  block_public_policy = true",
      "  ignore_public_acls = true",
      "  restrict_public_buckets = true", "}")))],
  ["INFRA-IAC-405",
    F("main.tf", tf(S('resource "aws_iam_policy" "p" {',
      '  policy = jsonencode({ Statement = [{ Action = "*",'
      + ' Resource = "*" }] })', "}"))),
    F("main.tf", tf(S('resource "aws_iam_policy" "p" {',
      '  policy = jsonencode({ Statement = [{ Action = "s3:GetObject",'
      + ' Resource = "arn:aws:s3:::data/*" }] })', "}")))],
  ["INFRA-IAC-406",
    F("main.tf", tf(S(
      'resource "aws_iam_role_policy_attachment" "a" {',
      '  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"',
      "}"))),
    F("main.tf", tf(S(
      'resource "aws_iam_role_policy_attachment" "a" {',
      '  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"',
      "}")))],
  ["INFRA-IAC-407",
    F("main.tf", tf(S('resource "aws_db_instance" "db" {',
      "  backup_retention_period = 0", "}"))),
    F("main.tf", tf(S('resource "aws_db_instance" "db" {',
      "  backup_retention_period = 7",
      "  storage_encrypted = true",
      "  publicly_accessible = false", "}")))],
  ["INFRA-IAC-408",
    F("main.tf", tf('resource "aws_ebs_volume" "v" { size = 10 }')),
    F("main.tf", tf(S('resource "aws_ebs_volume" "v" {',
      "  encrypted = true", "}")))],
  ["INFRA-IAC-409",
    F("main.tf", tf('resource "aws_kms_key" "k" {}')),
    F("main.tf", tf(S('resource "aws_kms_key" "k" {',
      "  enable_key_rotation = true", "}")))],
  ["INFRA-IAC-410",
    F("main.tf", tf(S('resource "aws_cloudtrail" "t" {',
      "  enable_log_file_validation = false", "}"))),
    F("main.tf", tf(S('resource "aws_cloudtrail" "t" {',
      "  enable_log_file_validation = true",
      "  is_multi_region_trail = true", "}")))],
  ["INFRA-IAC-411",
    F("main.tf", tf(S('resource "azurerm_storage_account" "s" {',
      "  allow_blob_public_access = true", "}"))),
    F("main.tf", tf(S('resource "azurerm_storage_account" "s" {',
      "  allow_blob_public_access = false",
      '  min_tls_version = "TLS1_2"', "}")))],
  ["INFRA-IAC-412",
    F("main.tf", tf(S(
      'resource "azurerm_network_security_rule" "ssh" {',
      '  source_address_prefix = "*"',
      '  destination_port_range = "22"', "}"))),
    F("main.tf", tf(S(
      'resource "azurerm_network_security_rule" "ssh" {',
      '  source_address_prefix = "10.0.0.0/8"',
      '  destination_port_range = "22"', "}")))],
  ["INFRA-IAC-413",
    F("main.tf", tf(S('resource "google_storage_bucket" "b" {',
      "  uniform_bucket_level_access = false", "}"))),
    F("main.tf", tf(S('resource "google_storage_bucket" "b" {',
      "  uniform_bucket_level_access = true", "}")))],
  ["INFRA-IAC-414",
    F("main.tf", tf(S('resource "google_compute_firewall" "fw" {',
      '  source_ranges = ["0.0.0.0/0"]', "  allow {",
      '    protocol = "tcp"', '    ports = ["22"]', "  }", "}"))),
    F("main.tf", tf(S('resource "google_compute_firewall" "fw" {',
      '  source_ranges = ["10.0.0.0/8"]', "  allow {",
      '    protocol = "tcp"', '    ports = ["22"]', "  }", "}")))],
  ["INFRA-IAC-415",
    F("main.tf", tf(S(
      'resource "google_sql_database_instance" "db" {',
      "  settings {", "    ip_configuration {",
      "      ipv4_enabled = true", "    }", "  }", "}"))),
    F("main.tf", tf(S(
      'resource "google_sql_database_instance" "db" {',
      "  settings {", "    ip_configuration {",
      "      ipv4_enabled = false", "      require_ssl = true",
      "    }", "  }", "}")))],
  ["INFRA-IAC-416",
    F("main.tf", tf(S('variable "db_password" {',
      `  default = "${SECRET}"`, "}"))),
    F("main.tf", tf(S('variable "db_password" {',
      "  sensitive = true", "}")))],
  ["INFRA-IAC-417",
    F("prod.tfvars", `db_password = "${SECRET}"`),
    F("prod.tfvars", 'region = "eu-west-1"')],
  ["INFRA-IAC-418",
    F("main.tf", tf(S('output "api_token" {',
      "  value = var.api_token", "}"))),
    F("main.tf", tf(S('output "api_token" {',
      "  value = var.api_token", "  sensitive = true", "}")))],
  ["INFRA-IAC-419",
    F("main.tf", tf(S('data "aws_iam_policy_document" "doc" {',
      "  statement {", "    principals {",
      '      type = "AWS"', '      identifiers = ["*"]',
      "    }", "  }", "}"))),
    F("main.tf", tf(S('data "aws_iam_policy_document" "doc" {',
      "  statement {", "    principals {",
      '      type = "AWS"',
      '      identifiers = ["arn:aws:iam::123456789012:root"]',
      "    }", "  }", "}")))],
  ["INFRA-IAC-420",
    F("main.tf", tf(S("locals {", `  api_secret = "${SECRET}"`, "}"))),
    F("main.tf", tf(S("locals {", '  region = "eu-west-1"', "}")))],
  ["INFRA-IAC-421",
    F("template.yaml", cfn(S("  DataBucket:", "    Type: AWS::S3::Bucket"))),
    F("template.yaml", cfn(S("  DataBucket:", "    Type: AWS::S3::Bucket",
      "    Properties:", "      PublicAccessBlockConfiguration:",
      "        BlockPublicAcls: true", "        BlockPublicPolicy: true",
      "        IgnorePublicAcls: true",
      "        RestrictPublicBuckets: true")))],
  ["INFRA-IAC-422",
    F("template.yaml", cfn(S("  Sg:", "    Type: AWS::EC2::SecurityGroup",
      "    Properties:", "      SecurityGroupIngress:",
      "      - IpProtocol: tcp", "        FromPort: 22",
      "        ToPort: 22", '        CidrIpv6: "::/0"'))),
    F("template.yaml", cfn(S("  Sg:", "    Type: AWS::EC2::SecurityGroup",
      "    Properties:", "      SecurityGroupIngress:",
      "      - IpProtocol: tcp", "        FromPort: 22",
      "        ToPort: 22", "        CidrIp: 10.0.0.0/8")))],
  ["INFRA-IAC-423",
    F("template.yaml", cfn(S("  Db:", "    Type: AWS::RDS::DBInstance",
      "    Properties:", "      BackupRetentionPeriod: 0",
      "      StorageEncrypted: true"))),
    F("template.yaml", cfn(S("  Db:", "    Type: AWS::RDS::DBInstance",
      "    Properties:", "      BackupRetentionPeriod: 7",
      "      StorageEncrypted: true")))],
  ["INFRA-IAC-424",
    F("template.yaml", cfn(S("  Fn:", "    Type: AWS::Lambda::Function",
      "    Properties:", "      Environment:", "        Variables:",
      `          API_KEY: ${SECRET}`))),
    F("template.yaml", cfn(S("  Fn:", "    Type: AWS::Lambda::Function",
      "    Properties:", "      Environment:", "        Variables:",
      "          LOG_LEVEL: info")))],
  ["INFRA-IAC-425",
    F("template.yaml", cfn(S("  Vol:", "    Type: AWS::EC2::Volume",
      "    Properties:", "      Size: 10"))),
    F("template.yaml", cfn(S("  Vol:", "    Type: AWS::EC2::Volume",
      "    Properties:", "      Size: 10", "      Encrypted: true")))],
  ["INFRA-IAC-431",
    F("main.bicep", S(
      "resource st 'Microsoft.Storage/storageAccounts@2023-01-01' = {",
      "  name: 'data'", "  properties: {",
      "    allowBlobPublicAccess: true", "  }", "}")),
    F("main.bicep", S(
      "resource st 'Microsoft.Storage/storageAccounts@2023-01-01' = {",
      "  name: 'data'", "  properties: {",
      "    allowBlobPublicAccess: false",
      "    minimumTlsVersion: 'TLS1_2'", "  }", "}"))],
  ["INFRA-IAC-432",
    F("main.bicep", S(
      "resource nsg 'Microsoft.Network/networkSecurityGroups@2023-01-01' = {",
      "  name: 'nsg'", "  properties: {", "    securityRules: [{",
      "      properties: {", "        sourceAddressPrefix: '*'",
      "        destinationPortRange: '22'", "      }", "    }]",
      "  }", "}")),
    F("main.bicep", S(
      "resource nsg 'Microsoft.Network/networkSecurityGroups@2023-01-01' = {",
      "  name: 'nsg'", "  properties: {", "    securityRules: [{",
      "      properties: {", "        sourceAddressPrefix: '10.0.0.0/8'",
      "        destinationPortRange: '22'", "      }", "    }]",
      "  }", "}"))],
  ["INFRA-IAC-433",
    F("main.bicep", S(
      "resource fw 'Microsoft.Sql/servers/firewallRules@2023-01-01' = {",
      "  name: 'open'", "  properties: {",
      "    startIpAddress: '0.0.0.0'",
      "    endIpAddress: '255.255.255.255'", "  }", "}")),
    F("main.bicep", S(
      "resource fw 'Microsoft.Sql/servers/firewallRules@2023-01-01' = {",
      "  name: 'office'", "  properties: {",
      "    startIpAddress: '203.0.113.10'",
      "    endIpAddress: '203.0.113.10'", "  }", "}"))],
  ["INFRA-IAC-434",
    F("main.bicep", S(
      "resource kv 'Microsoft.KeyVault/vaults@2023-01-01' = {",
      "  name: 'vault'", "  properties: {",
      "    enableSoftDelete: true", "  }", "}")),
    F("main.bicep", S(
      "resource kv 'Microsoft.KeyVault/vaults@2023-01-01' = {",
      "  name: 'vault'", "  properties: {",
      "    enablePurgeProtection: true", "  }", "}"))],
  ["INFRA-IAC-435",
    F("main.bicep", `param adminPassword string = '${SECRET}'`),
    F("main.bicep", S("@secure()", "param adminPassword string"))],
  ["INFRA-IAC-441",
    F("stack.ts", S('import * as s3 from "aws-cdk-lib/aws-s3";',
      "new s3.Bucket(this, 'Data', { publicReadAccess: true });")),
    F("stack.ts", S('import * as s3 from "aws-cdk-lib/aws-s3";',
      "new s3.Bucket(this, 'Data', {",
      "  blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL });"))],
  ["INFRA-IAC-442",
    F("stack.ts", S('import * as ec2 from "aws-cdk-lib/aws-ec2";',
      "sg.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(22));")),
    F("stack.ts", S('import * as ec2 from "aws-cdk-lib/aws-ec2";',
      "sg.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(443));"))],
  ["INFRA-IAC-443",
    F("index.ts", S('import * as aws from "@pulumi/aws";',
      "new aws.s3.Bucket('data', { acl: 'public-read' });")),
    F("index.ts", S('import * as aws from "@pulumi/aws";',
      "new aws.s3.Bucket('data', { acl: 'private' });"))],
  ["INFRA-IAC-444",
    F("stack.ts", S('import * as lambda from "aws-cdk-lib/aws-lambda";',
      "new lambda.Function(this, 'Fn', {",
      `  environment: { API_KEY: '${SECRET}' } });`)),
    F("stack.ts", S('import * as lambda from "aws-cdk-lib/aws-lambda";',
      "new lambda.Function(this, 'Fn', {",
      "  environment: { STAGE: 'production' } });"))],
  ["INFRA-IAC-451",
    F("playbook.yml", S("- name: deploy", "  hosts: all", "  tasks:",
      "  - name: run deploy", "    become: yes",
      '    shell: "deploy {{ version }}"')),
    F("playbook.yml", S("- name: deploy", "  hosts: all", "  tasks:",
      "  - name: restart", "    become: yes",
      '    shell: "systemctl restart app"'))],
  ["INFRA-IAC-452",
    F("playbook.yml", S("- name: fetch", "  hosts: all", "  tasks:",
      "  - name: download", "    get_url:",
      "      url: https://example.com/tool.tar.gz",
      "      dest: /tmp/tool.tar.gz")),
    F("playbook.yml", S("- name: fetch", "  hosts: all", "  tasks:",
      "  - name: download", "    get_url:",
      "      url: https://example.com/tool.tar.gz",
      "      dest: /tmp/tool.tar.gz",
      `      checksum: sha256:${"b".repeat(64)}`))],
  ["INFRA-IAC-453",
    F("playbook.yml", S("- name: cfg", "  hosts: all", "  tasks:",
      "  - name: copy config", "    copy:",
      "      src: app.conf", "      dest: /etc/app.conf",
      "      mode: '0777'")),
    F("playbook.yml", S("- name: cfg", "  hosts: all", "  tasks:",
      "  - name: copy config", "    copy:",
      "      src: app.conf", "      dest: /etc/app.conf",
      "      mode: '0644'"))],
  ["INFRA-IAC-454",
    F("playbook.yml", S("- name: harden", "  hosts: all", "  tasks:",
      "  - name: lock account", "    user:",
      "      name: deploy", "      password_lock: yes",
      "    ignore_errors: yes")),
    F("playbook.yml", S("- name: check", "  hosts: all", "  tasks:",
      "  - name: ping hosts", "    ping:",
      "    ignore_errors: yes"))],
  ["INFRA-IAC-455",
    F("playbook.yml", S("- name: pkgs", "  hosts: all", "  tasks:",
      "  - name: install", "    apt:", "      name: curl",
      "      allow_unauthenticated: yes")),
    F("playbook.yml", S("- name: pkgs", "  hosts: all", "  tasks:",
      "  - name: install", "    apt:", "      name: curl",
      "      state: present"))],
  ["INFRA-IAC-456",
    F("playbook.yml", S("- name: files", "  hosts: all", "  tasks:",
      "  - name: create file", "    file:",
      "      path: /tmp/app.log", "      state: touch",
      "      mode: '0777'")),
    F("playbook.yml", S("- name: files", "  hosts: all", "  tasks:",
      "  - name: create file", "    file:",
      "      path: /tmp/app.log", "      state: touch",
      "      mode: '0600'"))],
  ["INFRA-IAC-461",
    F("templates/deployment.yaml", S(
      "apiVersion: apps/v1", "kind: Deployment", "spec:",
      "  replicas: {{ .Values.replicaCount }}", "  template:",
      "    spec:", "      containers:", "      - name: app",
      "        image: {{ .Values.image }}",
      "        securityContext:", "          privileged: true")),
    F("templates/deployment.yaml", S(
      "apiVersion: apps/v1", "kind: Deployment", "spec:",
      "  replicas: {{ .Values.replicaCount }}", "  template:",
      "    spec:", "      containers:", "      - name: app",
      "        image: {{ .Values.image }}",
      "        securityContext:", "          runAsNonRoot: true"))],
  ["INFRA-IAC-462",
    F("values.yaml", S("replicaCount: 2", "image:",
      "  repository: nginx", "  tag: 1.25")),
    F("values.yaml", S("replicaCount: 2", "securityContext:",
      "  runAsNonRoot: true", "  allowPrivilegeEscalation: false"))],
  ["INFRA-IAC-463",
    F("Chart.yaml", S("apiVersion: v2", "name: app", "version: 1.0.0",
      "dependencies:", "  - name: redis", '    version: "*"',
      "    repository: https://charts.example.com")),
    F("Chart.yaml", S("apiVersion: v2", "name: app", "version: 1.0.0",
      "dependencies:", "  - name: redis", '    version: "17.3.7"',
      "    repository: https://charts.example.com"))],
  ["INFRA-IAC-464",
    F("values.yaml", S("securityContext:", "  runAsNonRoot: true",
      "service:", "  type: LoadBalancer")),
    F("values.yaml", S("securityContext:", "  runAsNonRoot: true",
      "service:", "  type: ClusterIP"))],
  ["INFRA-IAC-465",
    F("values.yaml", S("securityContext:", "  runAsNonRoot: true",
      "ingress:", "  enabled: true")),
    F("values.yaml", S("securityContext:", "  runAsNonRoot: true",
      "ingress:", "  enabled: true", "  tls:",
      "    - hosts:", "        - app.example.com"))],
  ["INFRA-CICD-501",
    F(".github/workflows/ci.yml", gha(S("    steps:",
      '    - run: echo "${{ github.event.issue.title }}"'))),
    F(".github/workflows/ci.yml", gha(S("    steps:",
      "    - env:", "        TITLE: ${{ github.event.issue.title }}",
      '      run: echo "$TITLE"')))],
  ["INFRA-CICD-502",
    F(".github/workflows/ci.yml", gha(S("    steps:",
      "    - uses: actions/upload-artifact@v4", "      with:",
      "        path: .env"))),
    F(".github/workflows/ci.yml", gha(S("    steps:",
      "    - uses: actions/upload-artifact@v4", "      with:",
      "        path: dist/")))],
  ["INFRA-CICD-503",
    F(".github/workflows/ci.yml", gha("    steps:\n    - run: echo ok",
      S("permissions:", "  contents: read", "  id-token: write"))),
    F(".github/workflows/ci.yml", gha("    steps:\n    - run: echo ok",
      S("permissions:", "  contents: read")))],
  ["INFRA-CICD-504",
    F(".github/workflows/ci.yml", S("name: ci", "on: pull_request",
      "jobs:", "  build:", "    runs-on: [self-hosted]",
      "    steps:", "    - run: echo ok")),
    F(".github/workflows/ci.yml", S("name: ci", "on: pull_request",
      "jobs:", "  build:", "    runs-on: ubuntu-latest",
      "    steps:", "    - run: echo ok"))],
  ["INFRA-CICD-505",
    F(".github/workflows/ci.yml", S("name: ci", "on: push", "jobs:",
      "  call:", "    uses: ./.github/workflows/reuse.yml",
      "    secrets: inherit")),
    F(".github/workflows/ci.yml", S("name: ci", "on: push", "jobs:",
      "  call:", "    uses: ./.github/workflows/reuse.yml",
      "    secrets:", "      token: ${{ secrets.DEPLOY_TOKEN }}"))],
  ["INFRA-CICD-506",
    F(".github/workflows/ci.yml", gha(S("    container: node:latest",
      "    steps:", "    - run: echo ok"))),
    F(".github/workflows/ci.yml", gha(S("    container: node:20.11.1",
      "    steps:", "    - run: echo ok")))],
  ["INFRA-CICD-507",
    F(".github/workflows/ci.yml", gha(S("    permissions: write-all",
      "    steps:", "    - run: echo ok"))),
    F(".github/workflows/ci.yml", gha(S("    permissions:",
      "      contents: read", "    steps:", "    - run: echo ok")))],
  ["INFRA-CICD-508",
    F(".github/workflows/ci.yml", gha(S("    steps:",
      "    - run: curl -k https://example.com/i.sh -o /tmp/i.sh"))),
    F(".github/workflows/ci.yml", gha(S("    steps:",
      "    - run: curl -fsSL https://example.com/i.sh -o /tmp/i.sh")))],
  ["INFRA-CICD-511",
    F(".gitlab-ci.yml", S("include: 'https://example.com/ci.yml'",
      "build:", "  script: echo ok")),
    F(".gitlab-ci.yml", S("include:", "  - local: ci/build.yml",
      "build:", "  script: echo ok"))],
  ["INFRA-CICD-512",
    F(".gitlab-ci.yml", S("test:", "  image: node:20.11.1",
      "  services:", "    - docker:latest",
      "  script: echo ok")),
    F(".gitlab-ci.yml", S("test:", "  image: node:20.11.1",
      "  services:", "    - postgres:16.2",
      "  script: echo ok"))],
  ["INFRA-CICD-513",
    F(".gitlab-ci.yml", S("build:", "  script: echo ok",
      "  artifacts:", "    paths:", "      - .env")),
    F(".gitlab-ci.yml", S("build:", "  script: echo ok",
      "  artifacts:", "    paths:", "      - dist/"))],
  ["INFRA-CICD-514",
    F(".gitlab-ci.yml", S("build:",
      "  script:", "    - curl https://example.com/i.sh | sh")),
    F(".gitlab-ci.yml", S("build:", "  script:",
      "    - curl -fsSL https://example.com/i.sh -o /tmp/i.sh",
      "    - sha256sum -c /tmp/i.sh.sha256"))],
  ["INFRA-CICD-515",
    F(".gitlab-ci.yml", S("sast:", "  stage: test",
      "  allow_failure: true", "  script: echo scan")),
    F(".gitlab-ci.yml", S("sast:", "  stage: test",
      "  allow_failure: false", "  script: echo scan"))],
  ["INFRA-CICD-521",
    F("Jenkinsfile", S("pipeline {", "  agent any", "  stages {",
      "    stage('Deploy') {", "      steps {",
      '        sh "deploy ${params.VERSION}"', "      }", "    }",
      "  }", "}")),
    F("Jenkinsfile", S("pipeline {", "  agent any", "  stages {",
      "    stage('Deploy') {", "      steps {",
      "        sh 'deploy $VERSION'", "      }", "    }",
      "  }", "}"))],
  ["INFRA-CICD-522",
    F("Jenkinsfile", S("pipeline {", "  agent any", "  stages {",
      "    stage('Deploy') {", "      steps {",
      '        echo "token is ${API_TOKEN}"', "      }", "    }",
      "  }", "}")),
    F("Jenkinsfile", S("pipeline {", "  agent any", "  stages {",
      "    stage('Deploy') {", "      steps {",
      '        echo "deploying"', "      }", "    }", "  }", "}"))],
  ["INFRA-CICD-523",
    F("Jenkinsfile", S("pipeline {", "  agent {", "    docker {",
      "      image 'node:20.11.1'", "      args '--privileged'",
      "    }", "  }", "  stages {", "    stage('Build') {",
      "      steps { sh 'npm ci' }", "    }", "  }", "}")),
    F("Jenkinsfile", S("pipeline {", "  agent {", "    docker {",
      "      image 'node:20.11.1'", "      args '-v /tmp:/tmp'",
      "    }", "  }", "  stages {", "    stage('Build') {",
      "      steps { sh 'npm ci' }", "    }", "  }", "}"))],
  ["INFRA-CICD-524",
    F("Jenkinsfile", S("pipeline {", "  agent any", "  stages {",
      "    stage('Checkout') {", "      steps {",
      "        git branch: 'main',"
      + " url: 'http://example.com/repo.git',"
      + " credentialsId: 'git-creds'", "      }", "    }", "  }", "}")),
    F("Jenkinsfile", S("pipeline {", "  agent any", "  stages {",
      "    stage('Checkout') {", "      steps {",
      "        git branch: 'main',"
      + " url: 'https://example.com/repo.git',"
      + " credentialsId: 'git-creds'", "      }", "    }", "  }", "}"))],
  ["INFRA-IAM-601",
    F("policy.json", JSON.stringify({ Version: "2012-10-17", Statement: [{
      Effect: "Allow", Action: "s3:GetObject",
      NotResource: "arn:aws:s3:::private/*" }] })),
    F("policy.json", JSON.stringify({ Version: "2012-10-17", Statement: [{
      Effect: "Allow", Action: "s3:GetObject",
      Resource: "arn:aws:s3:::data/*" }] }))],
  ["INFRA-IAM-602",
    F("policy.json", JSON.stringify({ Version: "2012-10-17", Statement: [{
      Effect: "Allow", Action: "s3:GetObject",
      Resource: "arn:aws:s3:::data/*",
      Condition: { IpAddress: { "aws:SourceIp": "0.0.0.0/0" } } }] })),
    F("policy.json", JSON.stringify({ Version: "2012-10-17", Statement: [{
      Effect: "Allow", Action: "s3:GetObject",
      Resource: "arn:aws:s3:::data/*",
      Condition: { IpAddress: { "aws:SourceIp": "203.0.113.0/24" } } }] }))],
  ["INFRA-IAM-603",
    F("trust.json", JSON.stringify({ Version: "2012-10-17", Statement: [{
      Effect: "Allow", Principal: "*", Action: "sts:AssumeRole" }] })),
    F("trust.json", JSON.stringify({ Version: "2012-10-17", Statement: [{
      Effect: "Allow",
      Principal: { AWS: "arn:aws:iam::123456789012:root" },
      Action: "sts:AssumeRole" }] }))],
  ["INFRA-IAM-604",
    F("role.json", JSON.stringify({
      roleDefinitionName: "Owner", scope: "/subscriptions/abc-123" })),
    F("role.json", JSON.stringify({
      roleDefinitionName: "Reader",
      scope: "/subscriptions/abc-123/resourceGroups/app" }))],
  ["INFRA-IAM-605",
    F("iam.json", JSON.stringify({ bindings: [{
      role: "roles/owner", members: ["user:a@example.com"] }] })),
    F("iam.json", JSON.stringify({ bindings: [{
      role: "roles/viewer", members: ["user:a@example.com"] }] }))],
  ["INFRA-IAM-606",
    F("iam.json", JSON.stringify({ bindings: [{
      role: "roles/storage.objectViewer", members: ["allUsers"] }] })),
    F("iam.json", JSON.stringify({ bindings: [{
      role: "roles/storage.objectViewer",
      members: ["user:a@example.com"] }] }))],
  ["INFRA-IAM-607",
    F("bucket-policy.json", JSON.stringify({
      Version: "2012-10-17", Statement: [{
        Effect: "Allow",
        Principal: { AWS: "arn:aws:iam::123456789012:root" },
        Action: "s3:GetObject", Resource: "arn:aws:s3:::data/*" }] })),
    F("bucket-policy.json", JSON.stringify({
      Version: "2012-10-17", Statement: [
        { Effect: "Allow",
          Principal: { AWS: "arn:aws:iam::123456789012:root" },
          Action: "s3:GetObject", Resource: "arn:aws:s3:::data/*" },
        { Effect: "Deny", Principal: "*", Action: "s3:*",
          Resource: "arn:aws:s3:::data/*",
          Condition: { Bool: { "aws:SecureTransport": "false" } } }] }))],
  ["INFRA-IAM-608",
    F("key-policy.json", JSON.stringify({
      Version: "2012-10-17", Statement: [{
        Effect: "Allow", Principal: "*", Action: "kms:Decrypt",
        Resource: "*" }] })),
    F("key-policy.json", JSON.stringify({
      Version: "2012-10-17", Statement: [{
        Effect: "Allow",
        Principal: { AWS: "arn:aws:iam::123456789012:root" },
        Action: "kms:Decrypt", Resource: "*" }] }))],
  ["INFRA-IMG-701",
    F("manifest.json", JSON.stringify({
      mediaType: "application/vnd.oci.image.manifest.v1+json",
      config: { digest: "sha256:short" },
      layers: [{ digest: "" }] })),
    F("manifest.json", JSON.stringify({
      mediaType: "application/vnd.oci.image.manifest.v1+json",
      config: { digest: DIGEST }, layers: [{ digest: DIGEST }],
      annotations: { provenance: "slsa", signature: "cosign" } }))],
  ["INFRA-IMG-702",
    F("manifest.json", JSON.stringify({
      mediaType: "application/vnd.oci.image.manifest.v1+json",
      config: { digest: DIGEST }, layers: [{ digest: DIGEST }],
      annotations: { signature: "cosign" } })),
    F("manifest.json", JSON.stringify({
      mediaType: "application/vnd.oci.image.manifest.v1+json",
      config: { digest: DIGEST }, layers: [{ digest: DIGEST }],
      annotations: { provenance: "slsa", signature: "cosign" } }))],
  ["INFRA-IMG-703",
    F("manifest.json", JSON.stringify({
      mediaType: "application/vnd.oci.image.manifest.v1+json",
      config: { digest: DIGEST }, layers: [{ digest: DIGEST }],
      annotations: { provenance: "slsa" } })),
    F("manifest.json", JSON.stringify({
      mediaType: "application/vnd.oci.image.manifest.v1+json",
      config: { digest: DIGEST }, layers: [{ digest: DIGEST }],
      annotations: { provenance: "slsa", signature: "cosign" } }))],
];

/* ---- registry integrity ---- */
check("registry has 111 INFRA rules", INFRA_RULES.length === 111,
  String(INFRA_RULES.length));
check("rule ids unique",
  new Set(INFRA_RULES.map((r) => r.id)).size === INFRA_RULES.length);
check("every rule has BN+EN explanation/remediation, CWE, version",
  INFRA_RULES.every((r) => r.explanation.bn && r.explanation.en
    && r.remediation.bn && r.remediation.en
    && /^CWE-\d+$/.test(r.cwe) && r.version === "2.0.0"
    && r.framework.length > 0));
check("analyzer version stays 2.0.0", INFRA_ANALYZER_VERSION === "2.0.0");
const fixtureRuleIds = new Set(FIXTURES.map(([id]) => id));
check("every INFRA rule has a fixture",
  INFRA_RULES.every((r) => fixtureRuleIds.has(r.id)),
  INFRA_RULES.filter((r) => !fixtureRuleIds.has(r.id))
    .map((r) => r.id).join(","));
check("no fixture for unknown rule",
  [...fixtureRuleIds].every((id) => INFRA_RULE_MAP.has(id)));

/* ---- per-rule positive/negative matrix (known fixtures) ---- */
let tp = 0; let fn = 0; let fp = 0; let tn = 0;
const projectIds = (files) => analyzeInfraProject(
  files.map(([name, text]) => ({ name, text })))
  .findings.map((f) => f.id);
for (const [id, vulnerable, safe] of FIXTURES) {
  const vulnIds = projectIds(vulnerable);
  const safeIds = projectIds(safe);
  if (vulnIds.includes(id)) tp++; else fn++;
  if (safeIds.includes(id)) fp++; else tn++;
  check(`${id} flags vulnerable fixture`, vulnIds.includes(id),
    vulnIds.join(","));
  check(`${id} does not flag safe fixture`, !safeIds.includes(id),
    safeIds.join(","));
}
console.log(`fixture matrix: TP=${tp} FN=${fn} FP=${fp} TN=${tn}`
  + ` (known-fixture matrix, not a real-world rate)`);
check("fixture matrix has no FN/FP", fn === 0 && fp === 0);

/* ---- Phase 29 CLD preservation ---- */
const cldDocker = analyzeInfraText("Dockerfile",
  S("FROM node:latest", "COPY . ."));
check("CLD docker findings preserved in infra scan",
  cldDocker.findings.some((f) => f.id.startsWith("CLD-DKR-")),
  cldDocker.findings.map((f) => f.id).join(","));
const cldK8s = analyzeInfraText("pod.yaml", pod({
  specExtra: "  hostNetwork: true" }));
check("CLD kubernetes findings preserved in infra scan",
  cldK8s.findings.some((f) => f.id.startsWith("CLD-K8S-")),
  cldK8s.findings.map((f) => f.id).join(","));
check("analyzeCloudText still works (Phase 29 entry point)",
  analyzeCloudText("Dockerfile", "FROM node:latest\n")
    .findings.length > 0);

/* ---- format detection ---- */
const formatCases = [
  ["Dockerfile", "FROM node:20\n", "dockerfile"],
  [".dockerignore", ".env\n", "dockerignore"],
  ["compose.yaml", "services: {}\n", "compose"],
  ["deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n", "kubernetes"],
  ["main.tf", 'resource "aws_s3_bucket" "b" {}\n', "terraform"],
  ["prod.tfvars", 'region = "eu"\n', "tfvars"],
  ["template.yaml", "AWSTemplateFormatVersion: '2010-09-09'\n"
    + "Resources:\n  B:\n    Type: AWS::S3::Bucket\n", "cloudformation"],
  ["main.bicep", "resource st 'Microsoft.Storage/storageAccounts@2023-01-01' = {}\n", "bicep"],
  ["stack.ts", 'import * as s3 from "aws-cdk-lib/aws-s3";\n', "aws-cdk"],
  ["index.ts", 'import * as aws from "@pulumi/aws";\n', "pulumi"],
  ["playbook.yml", "- name: x\n  hosts: all\n  tasks: []\n", "ansible"],
  ["values.yaml", "replicaCount: 2\ningress:\n  enabled: false\n", "helm"],
  ["templates/deployment.yaml", "apiVersion: apps/v1\nkind: Deployment\n"
    + "spec:\n  replicas: {{ .Values.replicaCount }}\n", "helm"],
  [".github/workflows/ci.yml", "name: ci\non: push\njobs: {}\n",
    "github-actions"],
  [".gitlab-ci.yml", "stages: [build]\n", "gitlab-ci"],
  ["Jenkinsfile", "pipeline { agent any }\n", "jenkins"],
  ["policy.json", '{"Statement":[]}', "iam-json"],
  ["manifest.json", JSON.stringify({
    mediaType: "application/vnd.oci.image.manifest.v1+json",
    config: {}, layers: [] }), "image-manifest"],
  ["sbom.json", '{"bomFormat":"CycloneDX","components":[]}', "sbom"],
];
for (const [name, text, expected] of formatCases) {
  check(`detect ${name} as ${expected}`,
    detectInfraFormat(name, text) === expected,
    detectInfraFormat(name, text));
}

/* ---- YAML parser upgrades ---- */
const anchored = parseYamlDocuments(S(
  "x-common: &common", "  privileged: true", "  read_only: true",
  "services:", "  app:", "    <<: *common",
  "    image: nginx:1.25"))[0];
check("YAML anchor/alias/merge key resolved",
  anchored.services.app.privileged === true
  && anchored.services.app.read_only === true
  && anchored.services.app.image === "nginx:1.25");
const tagged = parseYamlDocuments(S(
  "Resources:", "  Bucket:", "    Type: AWS::S3::Bucket",
  "    Properties:", '      BucketName: !Sub "${AWS::AccountId}-data"',
  "      KmsKey: !Ref KeyId"))[0];
check("CloudFormation intrinsic tags become opaque references",
  tagged.Resources.Bucket.Properties.BucketName.Sub
    === "${AWS::AccountId}-data"
  && tagged.Resources.Bucket.Properties.KmsKey.Ref === "KeyId");
const dup = parseYamlDocumentsDetailed("a: 1\na: 2\n");
check("YAML duplicate keys reported", dup.duplicateKeys.length > 0,
  JSON.stringify(dup.duplicateKeys));
let bombRejected = false;
try {
  const level = (n, prev) => `l${n}: &l${n} [${Array(9)
    .fill(`*l${prev}`).join(", ")}]`;
  parseYamlDocuments(S('l0: &l0 ["x","x","x","x","x","x","x","x","x"]',
    level(1, 0), level(2, 1), level(3, 2), level(4, 3), level(5, 4)));
} catch (err) {
  bombRejected = /alias-expansion/.test(String(err.message));
}
check("YAML alias-expansion bomb rejected with labelled error",
  bombRejected);
let unknownAlias = false;
try { parseYamlDocuments("a: *missing\n"); }
catch (err) { unknownAlias = /unknown-alias/.test(String(err.message)); }
check("YAML unknown alias labelled", unknownAlias);

/* ---- HCL expression subset ---- */
const hclDoc = parseHcl(S(
  'variable "region" { default = "eu-west-1" }',
  'variable "public" { default = false }',
  "locals {",
  '  name = "app-${var.region}"',
  '  mode = var.public ? "open" : "closed"',
  "  ports = [80, 443]",
  "}"));
const hclCtx = hclContext(hclDoc);
check("HCL variable default + interpolation evaluated",
  hclCtx.locals.get("name")?.value === "app-eu-west-1");
check("HCL literal conditional evaluated",
  hclCtx.locals.get("mode")?.value === "closed");
check("HCL list evaluated",
  JSON.stringify(hclCtx.locals.get("ports")?.value) === "[80,443]");
check("HCL unknown reference is NOT_ASSESSED (known=false)",
  evalHclExpr("aws_instance.web.id", hclCtx).known === false);
check("HCL unknown function is NOT_ASSESSED",
  evalHclExpr("timestamp()", hclCtx).known === false);
const tfvarsProject = analyzeInfraProject([
  { name: "main.tf", text: S(
    'variable "allow_public" { default = false }',
    'resource "azurerm_storage_account" "s" {',
    "  allow_blob_public_access = var.allow_public", "}") },
  { name: "prod.tfvars", text: "allow_public = true" },
]);
check("tfvars value flows into Terraform evaluation",
  tfvarsProject.findings.some((f) => f.id === "INFRA-IAC-411"));
const noTfvars = analyzeInfraText("main.tf", S(
  'variable "allow_public" { default = false }',
  'resource "azurerm_storage_account" "s" {',
  "  allow_blob_public_access = var.allow_public", "}"));
check("safe variable default does not flag",
  !noTfvars.findings.some((f) => f.id === "INFRA-IAC-411"));

/* ---- project behaviour ---- */
const dupProject = analyzeInfraProject([
  { name: "Dockerfile", text: dockerfile("COPY . .") },
  { name: "Dockerfile", text: dockerfile("COPY . .") },
  { name: ".dockerignore", text: S(".env", ".git") },
]);
const singleIds = analyzeInfraText("Dockerfile",
  dockerfile("COPY . .")).findings.map((f) => `${f.id}|${f.evidence}`);
check("project deduplicates identical findings",
  dupProject.findings.length === new Set(singleIds).size,
  `${dupProject.findings.length} vs ${new Set(singleIds).size}`);
const secureProject = analyzeInfraProject([
  { name: "Dockerfile", text: S(
    `FROM node:20.11.1-alpine@${DIGEST}`,
    "COPY src ./src", "USER node",
    "HEALTHCHECK CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1") },
  { name: ".dockerignore", text: S(".env", ".git", "node_modules") },
  { name: "compose.yaml", text: compose() },
  { name: "pod.yaml", text: `${pod()}\n---\n${S(
    "apiVersion: networking.k8s.io/v1", "kind: NetworkPolicy",
    "metadata: {name: default-deny, namespace: prod}",
    "spec:", "  podSelector: {}", "  policyTypes: [Ingress]")}` },
]);
const serious = secureProject.findings.filter(
  (f) => ["CRITICAL", "HIGH", "MEDIUM"].includes(f.severity));
check("hardened project has no CRITICAL/HIGH/MEDIUM findings",
  serious.length === 0,
  serious.map((f) => `${f.id}:${f.evidence}`).join(" | "));

/* ---- secret redaction everywhere ---- */
const secretScan = analyzeInfraText("prod.tfvars",
  `db_password = "${SECRET}"`);
const reportTexts = [
  infraReportJson("prod.tfvars", secretScan),
  infraReportSarif("prod.tfvars", secretScan),
  infraReportCsv(secretScan),
  infraReportHtml("prod.tfvars", secretScan),
  new TextDecoder().decode(infraReportPdf("prod.tfvars", secretScan)),
  JSON.stringify(secretScan.findings),
];
check("secret value absent from findings and all reports",
  reportTexts.every((t) => !t.includes(SECRET)));
const lambdaScan = analyzeInfraText("template.yaml", cfn(S(
  "  Fn:", "    Type: AWS::Lambda::Function", "    Properties:",
  "      Environment:", "        Variables:", `          API_KEY: ${SECRET}`)));
check("lambda secret redacted in findings",
  !JSON.stringify(lambdaScan.findings).includes(SECRET));

/* ---- reports ---- */
const reportScan = analyzeInfraText("Dockerfile",
  dockerfile("COPY . ."));
const jsonReport = JSON.parse(infraReportJson("Dockerfile", reportScan));
check("JSON report structure",
  jsonReport.newRuleCount === 111
  && Array.isArray(jsonReport.findings)
  && jsonReport.findings.every((f) => f.id && f.severity
    && f.confidence && "cwe" in f && f.remediation
    && f.remediationBn));
const sarif = JSON.parse(infraReportSarif("Dockerfile", reportScan));
check("SARIF 2.1.0 structure (structural check only)",
  sarif.version === "2.1.0"
  && sarif.runs[0].tool.driver.rules.length > 0
  && sarif.runs[0].results.length === reportScan.findings.length
  && sarif.runs[0].results.some(
    (r) => r.locations[0].physicalLocation.region?.startLine > 0));
const csv = infraReportCsv(reportScan);
check("CSV report header and rows",
  csv.startsWith("id,file,line,severity,confidence,cwe")
  && csv.trim().split("\n").length === reportScan.findings.length + 1);
const html = infraReportHtml("Dockerfile", reportScan);
check("HTML report contains findings, escaped",
  html.includes("INFRA-DKR-203") && html.includes("<!DOCTYPE html>"));
const pdf = infraReportPdf("Dockerfile", reportScan);
const pdfText = new TextDecoder().decode(pdf);
check("PDF report magic and EOF",
  pdfText.startsWith("%PDF-1.4") && pdfText.includes("%%EOF"));

/* ---- SBOM provenance/signature metadata ---- */
const sbomBare = analyzeInfraText("sbom.json", JSON.stringify({
  bomFormat: "CycloneDX", specVersion: "1.5",
  components: [{ name: "openssl", version: "3.0.0" }] }));
check("SBOM without provenance/signature metadata noted",
  sbomBare.findings.some((f) => f.id === "INFRA-IMG-702")
  && sbomBare.findings.some((f) => f.id === "INFRA-IMG-703"));
check("no invented CVE from name-only SBOM component",
  !sbomBare.findings.some((f) => /CVE-\d/.test(f.evidence)));

/* ---- malformed / oversized input labelled, never crashes ---- */
for (const [name, text] of [
  ["bad.yaml", "a: [unclosed\n  b: }"],
  ["bad.json", "{not json"],
  ["main.tf", 'resource "aws_s3_bucket" {'],
  ["main.bicep", "resource st 'Microsoft.Storage/storageAccounts@2023-01-01' = {"],
  ["pod.yaml", "apiVersion: v1\nkind: Pod\nspec: [broken"],
]) {
  let ok = true;
  try {
    const a = analyzeInfraText(name, text);
    ok = Array.isArray(a.findings) && Array.isArray(a.notAssessed);
  } catch { ok = false; }
  check(`malformed ${name} handled without crash`, ok);
}
const oversized = analyzeInfraText("Dockerfile",
  `FROM node:20\n${"# pad\n".repeat(900000)}`);
check("oversized input truncated and labelled NOT_ASSESSED",
  oversized.notes.some((n) => /truncated/.test(n)));

/* ---- UI / i18n integration ---- */
for (const key of ["cloudReportSarif", "cloudReportCsv",
  "cloudReportHtml", "cloudReportPdf", "cloudSeverityFilter",
  "cloudAllSeverities"]) {
  check(`i18n key ${key} has BN+EN`,
    Boolean(UI2[key]?.bn && UI2[key]?.en));
}
const indexHtml = readFileSync(new URL("./index.html", import.meta.url),
  "utf8");
for (const id of ["cloudSeverityFilter", "cloudReportSarifBtn",
  "cloudReportCsvBtn", "cloudReportHtmlBtn", "cloudReportPdfBtn"]) {
  check(`index.html has #${id}`, indexHtml.includes(`id="${id}"`));
}
const mainTs = readFileSync(new URL("./src/main.ts", import.meta.url),
  "utf8");
check("Cloud workspace uses infra analyzer",
  mainTs.includes("analyzeInfraText"));
check("limitations are honest about subsets and signatures",
  INFRA_LIMITATIONS.join(" ").includes("not rendered")
  && INFRA_LIMITATIONS.join(" ")
    .includes("no cryptographic signature verification"));

/* ---- benchmark (measured, this machine) ---- */
const benchFiles = [];
for (let i = 0; i < 25; i++) {
  benchFiles.push({ name: `svc-${i}/compose.yaml`, text: compose() });
  benchFiles.push({ name: `svc-${i}/pod.yaml`, text: pod() });
}
const bench = benchmarkInfra(benchFiles);
console.log(`benchmark: ${bench.files} files, ${bench.loc} LOC, `
  + `${bench.findings} findings, ${bench.ms} ms`);
check("benchmark measured over 50 files",
  bench.files === 50 && bench.loc > 0 && bench.ms >= 0);

console.log(`\nPhase 56: ${pass} passed, ${fail} failed`);
if (failures.length) {
  console.log(failures.map((f) => `FAIL ${f}`).join("\n"));
  process.exit(1);
}
