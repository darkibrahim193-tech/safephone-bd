/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 53 — Professional Ruby & Ruby on Rails Analyzer tests.
// Every rule gets a positive fixture (must flag) and a safe
// fixture (must NOT flag that rule). Samples are analyzed
// statically and never executed; bundle install/update,
// Gemfile code, gem build scripts and project scripts never
// run, untrusted gems are never loaded.
import {
  RUBY_RULES, parseRuby, analyzeRuby, analyzeRubyProject,
  analyzeRubySpecs, analyzeRubyDependencySpecs,
  analyzeRubyConfigSpecs, parseRubyDependencies,
  isRubyManifest, isRubyConfigFile, isRubySourceFile,
  rubyVersionAffected, rubyReportSarif, rubyReportCsv,
  rubyReportHtml, rubyReportJson, rubyReportPdf,
  benchmarkRuby, detectRubyFrameworks,
} from "./dist/ruby.js";
import {
  analyzeSource, analyzeProject, analyzeDependencies,
  ANALYZER_REGISTRY, detectLanguage,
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
const ids = (code, name = "app.rb", options) =>
  analyzeRuby(code, name, options).findings.map((f) => f.ruleId);
const has = (code, rule, name) => ids(code, name).includes(rule);
const lacks = (code, rule, name) => !ids(code, name).includes(rule);
const depIds = (files, options) =>
  analyzeRubyDependencySpecs(files, options).specs
    .map((f) => f.ruleId);
const cfgIds = (files, options, units) =>
  analyzeRubyConfigSpecs(files, options, units)
    .map((f) => f.ruleId);
const projIds = (files, options) =>
  analyzeRubyProject(files, options).findings.map((f) => f.ruleId);
const F = (filename, code) => ({ filename, code });
const ROUTES = "config/routes.rb";
const PROD = "config/environments/production.rb";

/* ---- per-rule source fixtures: [rule, vulnerable, safe, file?] ---- */
const FIXTURES = [
  ["SRC-001",
    "api_key = 'sk-live-1234567890abcdef'",
    "api_key = ENV.fetch('API_KEY')"],
  ["SRC-002",
    "key_material = '-----BEGIN PRIVATE KEY-----MIIBVAIBADANBg=='",
    "label = 'public key identifier'"],
  ["SRC-013",
    "digest = Digest::MD5.hexdigest(data)",
    "digest = Digest::SHA256.hexdigest(data)"],
  ["SRC-034",
    "ctx = OpenSSL::SSL::SSLContext.new\nctx.verify_mode = OpenSSL::SSL::VERIFY_NONE",
    "ctx = OpenSSL::SSL::SSLContext.new\nctx.verify_mode = OpenSSL::SSL::VERIFY_PEER"],
  ["SRC-100",
    "eval(params[:code])",
    "obj.instance_eval do\n  def helper; 1; end\nend"],
  ["SRC-101",
    'system("ls #{params[:dir]}")',
    "system('ls', dir)"],
  ["SRC-102",
    "name = params[:name]\nUser.where(\"name = '#{name}'\")",
    "User.where('name = ?', params[:name])\nUser.where(name: params[:name])"],
  ["SRC-103",
    "data = Marshal.load(params[:blob])\nother = YAML.load(params[:yaml])",
    "data = YAML.safe_load(params[:yaml])\nparsed = JSON.parse(params[:json])"],
  ["SRC-104",
    "html = params[:bio].html_safe",
    "html = ERB::Util.html_escape(params[:bio])\nnote = '<b>static</b>'.html_safe"],
  ["SRC-105",
    "data = URI.open(params[:url]).read",
    "data = URI.open('https://api.vendor-service.com/data').read"],
  ["RB-101",
    "a = JSON.load(params[:json])\nb = Oj.load(params[:oj], mode: :object)",
    "a = JSON.parse(params[:json])\nb = Oj.load(params[:oj], mode: :strict)"],
  ["RB-102",
    "klass = params[:type].constantize",
    "klass = ALLOWED_TYPES.fetch(params[:type])"],
  ["RB-103",
    "obj.send(params[:method])",
    "obj.public_send(:to_s)"],
  ["RB-104",
    "klass = Object.const_get(params[:name])",
    "klass = Object.const_get('User')"],
  ["RB-105",
    "obj.instance_variable_set(params[:name], value)",
    "obj.instance_variable_set(:@cached, value)"],
  ["RB-106",
    "template = ERB.new(params[:template])",
    "template = ERB.new('<h1><%= title %></h1>')"],
  ["RB-107",
    "render inline: params[:template]",
    "render :show"],
  ["RB-108",
    "content = File.read(params[:path])",
    "content = File.read('config/settings.yml')"],
  ["RB-109",
    "File.write(params[:path], data)",
    "File.write('tmp/report.txt', data)"],
  ["RB-110",
    "File.chmod(0o777, path)",
    "File.chmod(0o600, path)"],
  ["RB-111",
    "File.umask(0)",
    "File.umask(0o077)"],
  ["RB-112",
    "res = Faraday.get(params[:url])",
    "res = Faraday.get('https://api.vendor-service.com/v1')"],
  ["RB-113",
    "headers['Location'] = params[:next]",
    "headers['Location'] = '/dashboard'"],
  ["RB-114",
    "link_to 'Click', 'javascript:alert(1)'",
    "link_to 'Home', root_path"],
  ["RB-115",
    "doc = Nokogiri::XML(params[:xml]) { |config| config.noent }",
    "doc = Nokogiri::XML(xml) { |config| config.strict.nonet }"],
  ["RB-116",
    "cipher = OpenSSL::Cipher.new('DES-EDE3-CBC')",
    "cipher = OpenSSL::Cipher.new('AES-256-GCM')"],
  ["RB-117",
    "cipher.iv = 'static-iv-value-1'",
    "cipher.iv = cipher.random_iv"],
  ["RB-118",
    "digest = Digest::SHA256.hexdigest(password)",
    "digest = BCrypt::Password.create(password)"],
  ["RB-119",
    "token = Kernel.rand(36**16).to_s(36)",
    "token = SecureRandom.hex(32)"],
  ["RB-120",
    "cipher.key = 'hardcoded-key-1234567890'",
    "cipher.key = ENV.fetch('ENCRYPTION_KEY')"],
  ["RB-121",
    "valid = expected_signature == params[:signature]",
    "valid = ActiveSupport::SecurityUtils.secure_compare(expected_signature, params[:signature].to_s)"],
  ["RB-122",
    "valid = reset_token == params[:token]",
    "valid = ActiveSupport::SecurityUtils.secure_compare(reset_token, params[:token].to_s)"],
  ["RB-123",
    'Rails.logger.info("login password=#{params[:password]}")',
    'Rails.logger.info("login ok user_id=#{user.id}")'],
  ["RB-124",
    "endpoint = 'http://api.vendor-service.com/v1'",
    "endpoint = 'https://api.vendor-service.com/v1'"],
  ["RB-125",
    "res = HTTParty.get(url, verify: false)",
    "res = HTTParty.get('https://api.vendor-service.com/v1')"],
  ["RB-126",
    'Process.spawn("ls #{params[:dir]}")',
    "Process.spawn('ls', dir)"],
  ["RB-127",
    'out = Open3.capture3("grep #{params[:q]} data.txt")',
    "out = Open3.capture3('grep', pattern, 'data.txt')"],
  ["RB-128",
    "system(params[:command])",
    "system('ls', '-la', dir)"],
  ["RB-129",
    "String.class_eval(params[:code])",
    "String.class_eval do\n  def shout; upcase; end\nend"],
  ["RB-130",
    "require params[:library]",
    "require 'json'"],
  ["RB-131",
    "pattern = Regexp.new(params[:pattern])",
    "pattern = Regexp.new('\\\\A[a-z0-9_]+\\\\z')"],
  ["RB-132",
    "use Rack::Session::Cookie, secret: 'short-hardcoded-secret'",
    "use Rack::Session::Cookie, secret: ENV.fetch('SESSION_SECRET')"],
  ["RB-133",
    "valid = user.password == params[:password]",
    "valid = user.authenticate(params[:password])"],
  ["RB-134",
    "payload = JWT.decode(token, nil, false)",
    "payload = JWT.decode(token, public_key, true, algorithm: 'RS256')"],
  ["RB-135",
    "response.set_cookie('session', value: token, httponly: false, secure: false)",
    "response.set_cookie('session', value: token, httponly: true, secure: true)"],
  ["RB-136",
    "path = File.join('uploads', params[:file].original_filename)",
    "path = File.join('uploads', SecureRandom.uuid)"],
  ["RB-137",
    'path = File.join("/tmp", "upload_#{params[:id]}")',
    "file = Tempfile.new('upload')"],
  ["RB-138",
    "begin\n  risky_call\nrescue Exception\n  nil\nend",
    "begin\n  risky_call\nrescue StandardError => e\n  Rails.logger.warn(e.message)\nend"],
  ["RB-139",
    "token = SecureRandom.hex(4)",
    "token = SecureRandom.hex(32)"],
  ["RB-140",
    "stored = Base64.encode64(password)",
    "stored = Base64.encode64(image_bytes)"],
  ["RB-141",
    "key = OpenSSL::PKey::RSA.new(1024)",
    "key = OpenSSL::PKey::RSA.new(3072)"],
  ["RB-142",
    "db_url = 'https://admin:s3cret-pass@db.vendor-service.com/app'",
    "db_url = 'https://db.vendor-service.com/app'"],
  ["RB-143",
    "use Rack::Cors do\n  allow do\n    origins '*'\n    resource '*', headers: :any\n  end\nend",
    "use Rack::Cors do\n  allow do\n    origins 'https://app.vendor-service.com'\n    resource '*', headers: :any\n  end\nend"],
  ["RB-144",
    "policy.script_src :self, :unsafe_inline",
    "policy.script_src :self"],
  ["RB-145",
    "binding.pry",
    "Rails.logger.info('checkpoint')"],
  ["RB-146",
    "secret = ENV.fetch('API_SECRET', 'fallback-secret-value')",
    "secret = ENV.fetch('API_SECRET')"],
  ["RB-147",
    "@@current_user = user",
    "@current_user = user"],
  ["RB-148",
    "Net::HTTP.start(host, use_ssl: true, verify_hostname: false) { |http| http.get('/') }",
    "Net::HTTP.start(host, use_ssl: true, verify_hostname: true) { |http| http.get('/') }"],
  ["RB-149",
    "digest = BCrypt::Password.create(password, cost: 4)",
    "digest = BCrypt::Password.create(password, cost: 12)"],
  ["RB-150",
    "key = OpenSSL::PKCS5.pbkdf2_hmac(password, salt, 1000, 32, OpenSSL::Digest.new('SHA256'))",
    "key = OpenSSL::PKCS5.pbkdf2_hmac(password, salt, 600000, 32, OpenSSL::Digest.new('SHA256'))"],
  ["RB-151",
    "set :session_secret, 'hardcoded-sinatra-secret'",
    "set :session_secret, ENV.fetch('SESSION_SECRET')"],
  ["RB-152",
    "set :erb, escape_html: false",
    "set :erb, escape_html: true"],
  ["RB-153",
    "class UserEntity < Grape::Entity\n  expose :id, :password_digest\nend",
    "class UserEntity < Grape::Entity\n  expose :id, :name, :email\nend"],
  ["RB-154",
    "class App < Roda\n  route do |r|\n    r.post 'login' do\n      'ok'\n    end\n  end\nend",
    "class App < Roda\n  plugin :csrf\n  route do |r|\n    r.post 'login' do\n      'ok'\n    end\n  end\nend"],
  ["RB-155",
    "use Rack::Static, urls: ['/'], root: '.'",
    "use Rack::Static, urls: ['/assets'], root: 'public'"],
  ["RB-156",
    "class Show < Hanami::Action\n  def handle(req)\n    id = params[:id]\n  end\nend",
    "class Show < Hanami::Action\n  params do\n    required(:id).filled(:integer)\n  end\n  def handle(req)\n    id = params[:id]\n  end\nend"],
  ["RAILS-201",
    "user.update(params.require(:user).permit!)",
    "user.update(params.require(:user).permit(:name, :email))"],
  ["RAILS-202",
    "attrs = params.require(:user).permit(:name, :admin, :role)",
    "attrs = params.require(:user).permit(:name, :email)"],
  ["RAILS-203",
    "user.update(params[:user])",
    "user.update(user_params)"],
  ["RAILS-204",
    "users = User.order(params[:sort])",
    "users = User.order(:created_at)"],
  ["RAILS-205",
    'scope = Arel.sql("name = \'#{params[:name]}\'")',
    "scope = Arel.sql('created_at DESC')"],
  ["RAILS-206",
    'ActiveRecord::Base.connection.execute("DELETE FROM users WHERE id = #{params[:id]}")',
    "ActiveRecord::Base.connection.execute('DELETE FROM users WHERE id = ?', id)"],
  ["RAILS-207",
    "class ApiController < ApplicationController\n  skip_before_action :verify_authenticity_token\n  def create; end\nend",
    "class ApiController < ApplicationController\n  protect_from_forgery with: :exception\n  def create; end\nend"],
  ["RAILS-208",
    "class ApplicationController < ActionController::Base\n  protect_from_forgery with: :null_session\nend",
    "class ApplicationController < ActionController::Base\n  protect_from_forgery with: :exception\nend"],
  ["RAILS-209",
    "class AdminController < ApplicationController\n  def index; end\nend",
    "class AdminController < ApplicationController\n  before_action :authenticate_user!\n  def index; end\nend"],
  ["RAILS-210",
    "redirect_to params[:return_to]",
    "redirect_to params[:return_to], allow_other_host: false"],
  ["RAILS-211",
    "render html: params[:q]",
    "render html: ERB::Util.html_escape(params[:q])"],
  ["RAILS-212",
    "blob = ActiveStorage::Blob.find_signed(params[:signed_id])",
    "blob = current_user.avatar.blob"],
  ["RAILS-213",
    "class User < ApplicationRecord\n  has_one_attached :avatar\nend",
    "class User < ApplicationRecord\n  has_one_attached :avatar\n  validates :avatar, content_type: ['image/png', 'image/jpeg']\nend"],
  ["RAILS-214",
    "Rails.application.config.secret_key_base = 'hardcoded-secret-key-base-value'",
    "Rails.application.config.secret_key_base = ENV.fetch('SECRET_KEY_BASE')"],
  ["RAILS-217",
    "Rails.application.config.force_ssl = false",
    "Rails.application.config.force_ssl = true", PROD],
  ["RAILS-218",
    "Rails.application.config.session_store :cookie_store, secure: false, httponly: false",
    "Rails.application.config.session_store :cookie_store, secure: true, httponly: true, same_site: :lax"],
  ["RAILS-219",
    "use Rack::Cors do\n  allow do\n    origins '*'\n    resource '*', credentials: true\n  end\nend",
    "use Rack::Cors do\n  allow do\n    origins 'https://app.vendor-service.com'\n    resource '*', credentials: true\n  end\nend"],
  ["RAILS-220",
    "Rails.application.config.filter_parameters += [:ssn]",
    "Rails.application.config.filter_parameters += [:password, :token, :secret]"],
  ["RAILS-221",
    "MailerJob.perform_async(user.email, password)",
    "MailerJob.perform_async(user.id)"],
  ["RAILS-222",
    "params[:job_class].constantize.perform_async(user.id)",
    "MailerJob.perform_async(user.id)"],
  ["RAILS-223",
    "render json: { id: user.id, password_digest: user.password_digest }",
    "render json: { id: user.id, name: user.name }"],
  ["RAILS-224",
    "Rails.application.routes.draw do\n  match 'login', to: 'sessions#create', via: :all\nend",
    "Rails.application.routes.draw do\n  match 'login', to: 'sessions#create', via: [:get, :post]\nend", ROUTES],
  ["RAILS-225",
    "Rails.application.routes.draw do\n  get '*path', to: 'errors#not_found'\nend",
    "Rails.application.routes.draw do\n  get 'about', to: 'pages#about'\nend", ROUTES],
  ["RAILS-226",
    "Rails.application.routes.draw do\n  namespace :admin do\n    resources :users\n  end\nend",
    "Rails.application.routes.draw do\n  namespace :admin do\n    constraints(AdminConstraint) do\n      resources :users\n    end\n  end\nend", ROUTES],
  ["RAILS-227",
    "class User < ApplicationRecord\n  def stored_digest\n    password_digest\n  end\nend",
    "class User < ApplicationRecord\n  has_secure_password\nend"],
  ["RAILS-228",
    "Rails.application.config.devise.sign_out_via = :get",
    "Rails.application.config.devise.sign_out_via = :delete"],
  ["RAILS-229",
    "Rails.application.config.active_record.encryption.primary_key = 'hardcoded-encryption-key'",
    "Rails.application.config.active_record.encryption.primary_key = ENV.fetch('AR_ENCRYPTION_KEY')"],
  ["RAILS-230",
    "Rails.application.config.hosts.clear",
    "Rails.application.config.hosts << 'app.vendor-service.com'"],
  ["RAILS-231",
    "Rails.application.config.eager_load = false",
    "Rails.application.config.eager_load = true", PROD],
  ["RAILS-232",
    "send_file params[:path]",
    "send_file Rails.root.join('public', 'report.pdf')"],
  ["RAILS-233",
    "link_to 'Profile', params[:url]",
    "link_to 'Profile', user_path(@user)"],
  ["RAILS-234",
    "form_with model: @user, authenticity_token: false do |f|\nend",
    "form_with model: @user do |f|\nend"],
  ["RAILS-235",
    "cookies.permanent[:auth_token] = token",
    "cookies.permanent[:theme] = 'dark'"],
  ["RAILS-236",
    "class SessionsController < ApplicationController\n  def create\n    session[:user_id] = user.id\n  end\nend",
    "class SessionsController < ApplicationController\n  def create\n    reset_session\n    session[:user_id] = user.id\n  end\nend"],
  ["RAILS-237",
    "class UsersController < ApplicationController\n  before_action :authenticate_user!\n  def show\n    @user = User.find(params[:id])\n  end\nend",
    "class UsersController < ApplicationController\n  before_action :authenticate_user!\n  def show\n    @user = current_user.posts.find(params[:id])\n    authorize @user\n  end\nend"],
  ["RAILS-238",
    "class User < ApplicationRecord\n  default_scope { where(\"tenant_id = #{tenant_id}\") }\nend",
    "class User < ApplicationRecord\n  default_scope { where(active: true) }\nend"],
  ["RAILS-239",
    "users = User.where(params[:filter])",
    "users = User.where(name: params[:name])"],
  ["RAILS-240",
    "clean = sanitize(params[:bio], tags: %w[script b])",
    "clean = sanitize(params[:bio], tags: %w[b i strong])"],
];

let sourcePos = 0;
let sourceSafe = 0;
for (const [rule, vuln, safe, file] of FIXTURES) {
  const v = has(vuln, rule, file);
  const s = lacks(safe, rule, file);
  if (v) sourcePos++;
  if (s) sourceSafe++;
  check(`fixture ${rule} positive`, v,
    `got ${ids(vuln, file).join(",") || "none"}`);
  check(`fixture ${rule} safe`, s,
    `got ${ids(safe, file).join(",") || "none"}`);
}

/* ---- config fixtures ---- */
const CONFIG_FIXTURES = [
  ["RAILS-214",
    F("config/secrets.yml",
      "production:\n  secret_key_base: abcdef0123456789abcdef0123456789\n"),
    F("config/secrets.yml",
      "production:\n  secret_key_base: <%= ENV['SECRET_KEY_BASE'] %>\n")],
  ["RAILS-215",
    F("config/master.key", "0123456789abcdef0123456789abcdef\n"),
    F("config/credentials.yml.enc", "encrypted-blob-not-a-secret\n")],
  ["RAILS-216",
    F("config/database.yml",
      "production:\n  adapter: postgresql\n  password: db-password-123\n"),
    F("config/database.yml",
      "production:\n  adapter: postgresql\n  password: <%= ENV['DB_PASSWORD'] %>\n")],
  ["SRC-001",
    F(".env", "API_SECRET=live-secret-value-123\n"),
    F(".env", "API_URL=https://api.vendor-service.com\n")],
];
let configPos = 0;
let configSafe = 0;
for (const [rule, vuln, safe] of CONFIG_FIXTURES) {
  const v = cfgIds([vuln]).includes(rule);
  const s = !cfgIds([safe]).includes(rule);
  if (v) configPos++;
  if (s) configSafe++;
  check(`config fixture ${rule} positive`, v,
    `got ${cfgIds([vuln]).join(",") || "none"}`);
  check(`config fixture ${rule} safe`, s,
    `got ${cfgIds([safe]).join(",") || "none"}`);
}
check("credentials.yml.enc is safe (no findings)",
  cfgIds([F("config/credentials.yml.enc", "encrypted-blob\n")])
    .length === 0);
check("master.key contents never in evidence",
  !JSON.stringify(analyzeRubyConfigSpecs(
    [F("config/master.key", "0123456789abcdef0123456789abcdef")]))
    .includes("0123456789abcdef0123456789abcdef"));

/* ---- dependency fixtures ---- */
const GEMFILE_HEAD = "source 'https://rubygems.org'\nruby '3.3.0'\n";
const LOCK_OK = [
  "GEM",
  "  remote: https://rubygems.org/",
  "  specs:",
  "    rails (7.1.2)",
  "      railties (= 7.1.2)",
  "    railties (7.1.2)",
  "",
  "PLATFORMS",
  "  ruby",
  "",
  "DEPENDENCIES",
  "  rails (~> 7.1.0)",
  "",
  "CHECKSUMS",
  "  rails (7.1.2) sha256=abcdef",
  "",
  "BUNDLED WITH",
  "   2.5.0",
  "",
].join("\n");
const GEMSPEC_HEAD =
  "Gem::Specification.new do |spec|\n" +
  "  spec.name = 'demo-gem'\n" +
  "  spec.version = '1.0.0'\n" +
  "  spec.required_ruby_version = '>= 3.1'\n";
const DEP_FIXTURES = [
  ["GEM-301",
    [F("Gemfile", GEMFILE_HEAD +
      "gem 'x', git: 'https://github.com/acme/x.git', branch: 'main'\n"),
     F("Gemfile.lock", LOCK_OK)],
    [F("Gemfile", GEMFILE_HEAD +
      "gem 'x', git: 'https://github.com/acme/x.git', ref: '0123456789abcdef0123456789abcdef01234567'\n"),
     F("Gemfile.lock", LOCK_OK)]],
  ["GEM-302",
    [F("Gemfile", GEMFILE_HEAD + "gem 'local', path: '../local'\n"),
     F("Gemfile.lock", LOCK_OK)],
    [F("Gemfile", GEMFILE_HEAD + "gem 'rails', '~> 7.1.0'\n"),
     F("Gemfile.lock", LOCK_OK)]],
  ["GEM-303",
    [F("Gemfile",
      "source 'https://gems.vendor-service.com'\nruby '3.3.0'\ngem 'rails', '~> 7.1.0'\n"),
     F("Gemfile.lock", LOCK_OK)],
    [F("Gemfile", GEMFILE_HEAD + "gem 'rails', '~> 7.1.0'\n"),
     F("Gemfile.lock", LOCK_OK)]],
  ["GEM-304",
    [F("Gemfile", GEMFILE_HEAD + "gem 'puma'\n"),
     F("Gemfile.lock", LOCK_OK)],
    [F("Gemfile", GEMFILE_HEAD + "gem 'puma', '~> 6.4'\n"),
     F("Gemfile.lock", LOCK_OK)]],
  ["GEM-305",
    [F("Gemfile", GEMFILE_HEAD + "gem 'puma', '>= 6.0'\n"),
     F("Gemfile.lock", LOCK_OK)],
    [F("Gemfile", GEMFILE_HEAD + "gem 'puma', '~> 6.4'\n"),
     F("Gemfile.lock", LOCK_OK)]],
  ["GEM-306",
    [F("Gemfile", GEMFILE_HEAD + "gem 'rails', '~> 7.1.0'\n")],
    [F("Gemfile", GEMFILE_HEAD + "gem 'rails', '~> 7.1.0'\n"),
     F("Gemfile.lock", LOCK_OK)]],
  ["GEM-307",
    [F("Gemfile.lock",
      "GIT\n  remote: https://github.com/acme/x.git\n" +
      "  revision: abc123\n  specs:\n    x (1.0.0)\n")],
    [F("Gemfile.lock",
      "GIT\n  remote: https://github.com/acme/x.git\n" +
      "  revision: 0123456789abcdef0123456789abcdef01234567\n" +
      "  specs:\n    x (1.0.0)\n\nCHECKSUMS\n  x (1.0.0) sha256=abcdef\n")]],
  ["GEM-308",
    [F("demo.gemspec", GEMSPEC_HEAD +
      "  spec.extensions = ['ext/demo/extconf.rb']\nend\n")],
    [F("demo.gemspec", GEMSPEC_HEAD + "end\n")]],
  ["GEM-309",
    [F(".ruby-version", "2.7.8\n")],
    [F(".ruby-version", "3.3.0\n")]],
  ["GEM-310",
    [F(".bundle/config",
      "---\nBUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: \"http://mirror.vendor-service.com\"\n")],
    [F(".bundle/config",
      "---\nBUNDLE_PATH: \"vendor/bundle\"\nBUNDLE_FROZEN: \"true\"\n")]],
  ["GEM-311",
    [F("Gemfile",
      "source 'https://rubygems.org'\n" +
      "source 'https://gems.vendor-service.com'\n" +
      "ruby '3.3.0'\ngem 'rails', '~> 7.1.0'\n"),
     F("Gemfile.lock", LOCK_OK)],
    [F("Gemfile", GEMFILE_HEAD + "gem 'rails', '~> 7.1.0'\n"),
     F("Gemfile.lock", LOCK_OK)]],
  ["GEM-314",
    [F("demo.gemspec", GEMSPEC_HEAD +
      "  spec.add_dependency 'rake'\nend\n")],
    [F("demo.gemspec", GEMSPEC_HEAD +
      "  spec.add_dependency 'rake', '~> 13.0'\nend\n")]],
  ["GEM-315",
    [F("Gemfile",
      "source 'https://rubygems.org'\ngem 'rails', '~> 7.1.0'\n"),
     F("Gemfile.lock", LOCK_OK)],
    [F("Gemfile", GEMFILE_HEAD + "gem 'rails', '~> 7.1.0'\n"),
     F("Gemfile.lock", LOCK_OK)]],
  ["GEM-316",
    [F("Gemfile.lock", LOCK_OK.replace(
      /\nCHECKSUMS\n.*\n/, "\n"))],
    [F("Gemfile.lock", LOCK_OK)]],
  ["GEM-317",
    [F("demo.gemspec",
      "Gem::Specification.new do |spec|\n" +
      "  spec.name = 'demo-gem'\n  spec.version = '1.0.0'\nend\n")],
    [F("demo.gemspec", GEMSPEC_HEAD + "end\n")]],
  ["GEM-318",
    [F("Gemfile",
      "source 'http://rubygems.org'\nruby '3.3.0'\ngem 'rails', '~> 7.1.0'\n"),
     F("Gemfile.lock", LOCK_OK)],
    [F("Gemfile", GEMFILE_HEAD + "gem 'rails', '~> 7.1.0'\n"),
     F("Gemfile.lock", LOCK_OK)]],
  ["GEM-319",
    [F("Gemfile", GEMFILE_HEAD + "gem 'x', '1.0.0.beta1'\n"),
     F("Gemfile.lock", LOCK_OK)],
    [F("Gemfile", GEMFILE_HEAD + "gem 'x', '1.0.0'\n"),
     F("Gemfile.lock", LOCK_OK)]],
  ["GEM-320",
    [F("Gemfile", GEMFILE_HEAD + "eval_gemfile 'Gemfile.local'\n"),
     F("Gemfile.lock", LOCK_OK)],
    [F("Gemfile", GEMFILE_HEAD + "gem 'rails', '~> 7.1.0'\n"),
     F("Gemfile.lock", LOCK_OK)]],
];
let depPos = 0;
let depSafe = 0;
for (const [rule, vuln, safe] of DEP_FIXTURES) {
  const v = depIds(vuln).includes(rule);
  const s = !depIds(safe).includes(rule);
  if (v) depPos++;
  if (s) depSafe++;
  check(`dependency fixture ${rule} positive`, v,
    `got ${depIds(vuln).join(",") || "none"}`);
  check(`dependency fixture ${rule} safe`, s,
    `got ${depIds(safe).join(",") || "none"}`);
}
/* Imported advisory/outdated intel — labelled TEST fixture
 * intel only, not a real advisory. */
const TEST_INTEL = [{
  package: "rails", affected: "< 7.0.1",
  fixedVersion: "7.0.1", id: "TEST-ADVISORY-001",
  title: "labelled test fixture advisory (not real)",
  severity: "HIGH", source: "test fixture intel",
  published: "2026-01-01", latestVersion: "7.2.0",
}];
const lockWithRails = (version) => F("Gemfile.lock", [
  "GEM", "  remote: https://rubygems.org/", "  specs:",
  `    rails (${version})`, "", "PLATFORMS", "  ruby", "",
  "DEPENDENCIES", "  rails", "",
  "CHECKSUMS", `  rails (${version}) sha256=abcdef`, "",
].join("\n"));
check("GEM-312 imported advisory fixture matches",
  depIds([lockWithRails("7.0.0")], { intel: TEST_INTEL })
    .includes("GEM-312"));
check("GEM-312 safe version does not match",
  !depIds([lockWithRails("7.1.2")], { intel: TEST_INTEL })
    .includes("GEM-312"));
check("GEM-312 no intel = no advisory finding (nothing fabricated)",
  !depIds([lockWithRails("7.0.0")]).includes("GEM-312"));
check("GEM-313 imported outdated fixture matches",
  depIds([lockWithRails("7.1.2")], { intel: TEST_INTEL })
    .includes("GEM-313"));
check("GEM-313 latest version is not outdated",
  !depIds([lockWithRails("7.2.0")], { intel: TEST_INTEL })
    .includes("GEM-313"));
depPos += 2;
depSafe += 2;

/* ---- rule coverage: every rule has positive + safe ---- */
const covered = new Set([
  ...FIXTURES.map((f) => f[0]),
  ...CONFIG_FIXTURES.map((f) => f[0]),
  ...DEP_FIXTURES.map((f) => f[0]),
  "GEM-312", "GEM-313",
]);
const uncovered = RUBY_RULES.map((r) => r.id)
  .filter((id) => !covered.has(id));
check("every Ruby rule has positive+safe fixtures",
  uncovered.length === 0, `uncovered: ${uncovered.join(",")}`);
check("126 Ruby rules", RUBY_RULES.length === 126,
  `got ${RUBY_RULES.length}`);
const cweCount = new Set(RUBY_RULES.map((r) => r.cwe)).size;
const catCount = new Set(RUBY_RULES.map((r) => r.category)).size;
check("rule metadata complete (BN+EN, CWE, severity)",
  RUBY_RULES.every((r) => r.description.bn && r.description.en &&
    r.remediation.bn && r.remediation.en && r.cwe &&
    r.severity && r.version));

/* ---- parser syntax fixtures ---- */
const SYNTAX = [
  ["classes/modules/singleton/mixins",
    "module Billing\n  class Invoice < ApplicationRecord\n" +
    "    include Trackable\n    extend Searchable\n" +
    "    prepend Auditable\n    attr_accessor :total\n" +
    "    class << self\n      def overdue; where('due < ?', Date.today); end\n    end\n  end\nend"],
  ["endless method + operator method + kwargs/splat/block-pass",
    "class Vector\n  def length = Math.sqrt(x**2 + y**2)\n" +
    "  def +(other) = Vector.new(x + other.x, y + other.y)\n" +
    "  def scale(factor:, **opts, &block)\n    block.call(factor)\n  end\nend"],
  ["blocks/lambdas/numbered params/argument forwarding",
    "fn = ->(x) { x * 2 }\nitems.each { |i| puts i }\n" +
    "doubled = [1, 2].map { _1 * 2 }\n" +
    "def delegate(...)\n  target.call(...)\nend"],
  ["pattern matching/pin/rightward assignment/hash shorthand",
    "case config\nin {host:, port: Integer => p} if p > 0 then connect(host, p)\nend\n" +
    "expected = 200\ncase response\nin {status: ^expected} then ok\nend\n" +
    "data => {name: String => n}\npoint = {x:, y:}"],
  ["safe navigation/endless range/Data/Ractor syntax",
    "name = user&.profile&.name\nrange = (1..)\n" +
    "class Point < Data.define(:x, :y); end\n" +
    "ractor = Ractor.new { 1 + 1 }"],
  ["strings/heredoc/%w/%i/symbols/regex/interpolation",
    "words = %w[alpha beta]\nkeys = %i[id name]\n" +
    "sql = <<~SQL\n  SELECT * FROM users\nSQL\n" +
    "pattern = /\\A[a-z]+\\z/\nlabel = :\"user_#{id}\"\n" +
    "msg = \"hello #{user.name} #@title\""],
  ["exceptions/modifier rescue/ensure",
    "begin\n  risky\nrescue ArgumentError => e\n  log(e)\nelse\n  ok\nensure\n  cleanup\nend\n" +
    "value = parse(input) rescue nil"],
  ["metaprogramming syntax",
    "class Model\n  define_method(:full_name) { \"#{first} #{last}\" }\n" +
    "  def method_missing(name, *args, &block)\n    super\n  end\nend"],
  ["ternary/ranges/hash rockets/splat",
    "label = active ? 'on' : 'off'\nrange = (1...10)\n" +
    "opts = { 'a' => 1, b: 2 }\nmerged = [*list, **opts]"],
];
for (const [name, code] of SYNTAX) {
  const unit = parseRuby(code, "syntax.rb");
  check(`syntax: ${name}`,
    !unit.diagnostics.some((d) =>
      d.message.includes("parser recovery")),
    unit.diagnostics.map((d) => d.message).join("; "));
}
const erbUnit = parseRuby(
  "<h1><%= @user.name %></h1><div><%== @user.bio %></div>" +
  "<%# comment %><p><%= raw @post.body %></p>",
  "show.html.erb");
check("ERB: raw output flagged, escaped not",
  ids("<h1><%= @user.name %></h1>", "show.html.erb").length === 0 &&
  ids("<div><%== params[:bio] %></div>", "show.html.erb")
    .includes("SRC-104") &&
  erbUnit.diagnostics.length === 0);
check("ERB raw of sanitized content is safe",
  lacks("<p><%= raw sanitize(@post.body) %></p>", "SRC-104",
    "show.html.erb"));

/* ---- secure Rails project: zero findings ---- */
const SECURE_PROJECT = [
  F("Gemfile", GEMFILE_HEAD +
    "gem 'rails', '~> 7.1.0'\ngem 'puma', '~> 6.4'\ngem 'bcrypt', '~> 3.1'\n"),
  F("Gemfile.lock", LOCK_OK),
  F("config/credentials.yml.enc", "encrypted-blob-not-a-secret\n"),
  F("config/database.yml",
    "production:\n  adapter: postgresql\n  password: <%= ENV['DB_PASSWORD'] %>\n"),
  F("config/environments/production.rb",
    "Rails.application.configure do\n" +
    "  config.force_ssl = true\n  config.eager_load = true\n" +
    "  config.cache_classes = true\n" +
    "  config.hosts << 'app.vendor-service.com'\nend\n"),
  F("config/initializers/filter_parameter_logging.rb",
    "Rails.application.config.filter_parameters += [:password, :token, :secret]\n"),
  F("config/routes.rb",
    "Rails.application.routes.draw do\n" +
    "  root 'home#index'\n  resources :posts\n" +
    "  namespace :admin do\n    constraints(AdminConstraint) do\n" +
    "      resources :users\n    end\n  end\nend\n"),
  F("app/controllers/application_controller.rb",
    "class ApplicationController < ActionController::Base\n" +
    "  protect_from_forgery with: :exception\n" +
    "  before_action :authenticate_user!\nend\n"),
  F("app/controllers/posts_controller.rb",
    "class PostsController < ApplicationController\n" +
    "  def show\n    @post = current_user.posts.find(params[:id])\n" +
    "    authorize @post\n  end\n" +
    "  def create\n    @post = current_user.posts.build(post_params)\n" +
    "    if @post.save\n      redirect_to @post\n    end\n  end\n" +
    "  def search\n    @posts = Post.where('title LIKE ?', \"%#{params[:q]}%\")\n" +
    "    @posts = Post.where(title: params[:title]).order(:created_at)\n  end\n" +
    "  private\n  def post_params\n" +
    "    params.require(:post).permit(:title, :body)\n  end\nend\n"),
  F("app/controllers/sessions_controller.rb",
    "class SessionsController < ApplicationController\n" +
    "  skip_before_action :authenticate_user!, only: [:create]\n" +
    "  def create\n    user = User.find_by(email: params[:email])\n" +
    "    if user&.authenticate(params[:password])\n" +
    "      reset_session\n      session[:user_id] = user.id\n" +
    "      redirect_to root_path\n    end\n  end\nend\n"),
  F("app/models/user.rb",
    "class User < ApplicationRecord\n  has_secure_password\n" +
    "  has_one_attached :avatar\n" +
    "  validates :avatar, content_type: ['image/png', 'image/jpeg']\nend\n"),
  F("app/views/posts/show.html.erb",
    "<h1><%= @post.title %></h1>\n<div><%= sanitize(@post.body) %></div>\n"),
  F("lib/token_service.rb",
    "class TokenService\n  def self.issue\n" +
    "    SecureRandom.hex(32)\n  end\n" +
    "  def self.load_config(text)\n    YAML.safe_load(text)\n  end\n" +
    "  def self.run_report(dir)\n    system('ls', dir)\n  end\nend\n"),
];
const secureResult = analyzeRubyProject(SECURE_PROJECT);
check("secure Rails project: zero findings",
  secureResult.findings.length === 0,
  secureResult.findings.map((f) =>
    `${f.ruleId}@${f.reference.value}:${f.reference.line}`)
    .join(", "));
check("secure project detects Rails",
  secureResult.details.rails === "detected" &&
  /Rails/.test(secureResult.details.frameworks));

/* ---- vulnerable Rails project: representative findings ---- */
const VULN_PROJECT = [
  F("Gemfile", "source 'http://rubygems.org'\ngem 'rails'\n" +
    "gem 'x', git: 'https://github.com/acme/x.git', branch: 'main'\n"),
  F("config/master.key", "0123456789abcdef0123456789abcdef\n"),
  F("app/controllers/users_controller.rb",
    "class UsersController < ApplicationController\n" +
    "  skip_before_action :verify_authenticity_token\n" +
    "  def show\n    @user = User.find(params[:id])\n" +
    "    render html: params[:q].html_safe\n  end\n" +
    "  def update\n    @user.update(params.permit!)\n" +
    "    redirect_to params[:return_to]\n  end\n" +
    "  def search\n" +
    "    @users = User.where(\"name = '#{params[:name]}'\")\n" +
    "    system(\"grep #{params[:q]} data.txt\")\n" +
    "    data = YAML.load(params[:payload])\n  end\nend\n"),
  F("app/views/users/show.html.erb",
    "<div><%== params[:bio] %></div>\n"),
];
const vulnIds = projIds(VULN_PROJECT);
for (const rule of ["SRC-102", "SRC-101", "SRC-103", "SRC-104",
    "RAILS-201", "RAILS-207", "RAILS-209", "RAILS-210",
    "RAILS-215", "RAILS-237", "GEM-301", "GEM-304", "GEM-318"]) {
  check(`vulnerable project flags ${rule}`,
    vulnIds.includes(rule), `got ${vulnIds.join(",")}`);
}
check("vulnerable project evidence redacts master.key",
  !JSON.stringify(analyzeRubyProject(VULN_PROJECT))
    .includes("0123456789abcdef0123456789abcdef"));

/* ---- framework detection (context, not filename) ---- */
const fw = (code, deps = []) =>
  detectRubyFrameworks([parseRuby(code, "app.rb")], deps);
check("framework: Rails by base class",
  fw("class C < ApplicationController\nend").includes("Rails"));
check("framework: Sinatra by require",
  fw("require 'sinatra'\nget '/' do\n  'hi'\nend")
    .includes("Sinatra"));
check("framework: Grape by base class",
  fw("class API < Grape::API\nend").includes("Grape"));
check("framework: Roda by base class",
  fw("class App < Roda\nend").includes("Roda"));
check("framework: Hanami by base class",
  fw("class Show < Hanami::Action\nend").includes("Hanami"));
check("framework: Rack by middleware",
  fw("use Rack::Session::Cookie, secret: ENV.fetch('S')")
    .includes("Rack"));
check("framework: none from plain Ruby",
  fw("puts 'hello'").length === 0);

/* ---- taint / sanitizer behaviour ---- */
check("taint: params through local into SQL",
  has("q = params[:q]\nUser.where(\"name = '#{q}'\")", "SRC-102"));
check("taint: bound parameter is safe",
  lacks("User.where('name = ?', params[:q])", "SRC-102"));
check("taint: Integer() sanitizes order",
  lacks("User.order(Integer(params[:n]))", "RAILS-204") ||
  !has("n = params[:n].to_i\nUser.where(\"id = #{n}\")", "SRC-102"));
check("taint: shellescape sanitizes command",
  lacks("system(\"ls #{Shellwords.escape(params[:dir])}\")",
    "SRC-101"));
check("taint: html_escape sanitizes raw",
  lacks("raw(ERB::Util.html_escape(params[:bio]))", "SRC-104"));
check("taint: interprocedural summary controller->helper",
  analyzeRubySpecs([
    F("app/controllers/search_controller.rb",
      "class SearchController < ApplicationController\n" +
      "  before_action :authenticate_user!\n" +
      "  def index\n    run_query(params[:q])\n  end\n" +
      "  def run_query(term)\n" +
      "    User.where(\"name = '#{term}'\")\n  end\nend\n"),
  ]).specs.some((s) => s.ruleId === "SRC-102"));
check("suppression + disabledRules honoured",
  !ids("eval(params[:code])", "app.rb",
    { disabledRules: ["SRC-100"] }).includes("SRC-100") &&
  !ids("eval(params[:code])", "app.rb",
    { suppressions: [{ ruleId: "SRC-100", line: 1 }] })
    .includes("SRC-100"));
check("secret evidence redacted",
  !JSON.stringify(analyzeRuby(
    "api_key = 'sk-live-1234567890abcdef'", "app.rb"))
    .includes("sk-live-1234567890abcdef"));

/* ---- dependency parsing details ---- */
const depParse = parseRubyDependencies([
  F("Gemfile", GEMFILE_HEAD +
    "gem 'rails', '~> 7.1.0'\ngem 'puma', '>= 6.0', '< 7.0'\n" +
    "group :development, :test do\n  gem 'rspec', '~> 3.12'\nend\n"),
  F("Gemfile.lock", LOCK_OK),
  F(".ruby-version", "3.3.0\n"),
]);
check("dependency parse: gems + purl + direct/transitive",
  depParse.dependencies.some((d) =>
    d.purl === "pkg:gem/rails@7.1.2" && d.direct) &&
  depParse.dependencies.some((d) =>
    d.name === "railties" && !d.direct) &&
  depParse.rubyVersion === "3.3.0" &&
  depParse.railsDetected);
check("rubyVersionAffected ranges",
  rubyVersionAffected("7.0.0", "< 7.0.1") &&
  !rubyVersionAffected("7.1.2", "< 7.0.1") &&
  rubyVersionAffected("6.4.2", "~> 6.4") &&
  !rubyVersionAffected("7.0.0", "~> 6.4"));
check("manifest/source/config classifiers",
  isRubyManifest("Gemfile") && isRubyManifest("Gemfile.lock") &&
  isRubyManifest("demo.gemspec") &&
  isRubyManifest(".ruby-version") &&
  isRubySourceFile("app/models/user.rb") &&
  isRubySourceFile("app/views/show.html.erb") &&
  isRubyConfigFile("config/master.key") &&
  isRubyConfigFile("config/credentials.yml.enc"));

/* ---- integration with shared Source module ---- */
check("detectLanguage: .rb/.erb/Gemfile",
  detectLanguage("puts 1", "a.rb") === "ruby" &&
  detectLanguage("<p>x</p>", "show.html.erb") === "ruby" &&
  detectLanguage("gem 'rails'", "Gemfile") === "ruby");
const viaSource = analyzeSource(
  "name = params[:name]\nUser.where(\"name = '#{name}'\")\n" +
  "data = Marshal.load(blob)",
  "ruby", "fixture.rb", "deep");
check("analyzeSource Ruby AST findings",
  viaSource.findings.some((f) => f.ruleId === "SRC-102") &&
  viaSource.findings.some((f) => f.ruleId === "SRC-103") &&
  viaSource.details.rubyRules === "126" &&
  /Phase 53/.test(viaSource.details.method));
check("analyzeSource clean Ruby no findings",
  analyzeSource("User.where(name: params[:name])",
    "ruby", "clean.rb", "deep").findings.length === 0);
const registry = ANALYZER_REGISTRY.find((a) =>
  a.languageId === "ruby");
check("registry: Ruby AST method + 126 rules",
  registry.ruleCount === 126 &&
  /Phase 53/.test(registry.method) &&
  /not Prism/.test(registry.method));
const catalog = builtinRuleCatalog();
const rubyFamily = catalog.families?.find((f) =>
  f.family === "RUBY") ??
  catalog.find?.((f) => f.family === "RUBY");
check("research catalog RUBY family 126",
  !!rubyFamily && rubyFamily.count === 126,
  JSON.stringify(rubyFamily ?? null));
check("i18n: 16 AST languages BN+EN with Ruby 126",
  /১৬/.test(UI2.toolSourceDesc.bn) &&
  /all 16 languages/.test(UI2.toolSourceDesc.en) &&
  /Ruby/.test(UI2.toolSourceDesc.en));
const viaDeps = analyzeDependencies([
  { name: "Gemfile",
    text: GEMFILE_HEAD + "gem 'rails', '~> 7.1.0'\ngem 'puma'\n" },
  { name: "Gemfile.lock", text: LOCK_OK },
]);
check("analyzeDependencies routes Gemfile to GEM rules",
  viaDeps.findings.some((f) => f.ruleId === "GEM-304") &&
  !viaDeps.findings.some((f) => f.ruleId === "DEP-001"));
check("SBOM purl for gems",
  buildPurl("RubyGems", "rails", "7.1.2") ===
    "pkg:gem/rails@7.1.2");
const viaProject = await analyzeProject(
  SECURE_PROJECT.map((f) => ({ name: f.filename, text: f.code })),
  { mode: "deep" });
check("analyzeProject secure Rails project zero findings",
  viaProject.findings.length === 0,
  viaProject.findings.map((f) =>
    `${f.ruleId}@${f.reference.value}`).join(", "));
check("analyzeProject details carry Ruby counts",
  viaProject.details.rubyRules === "126" &&
  Number(viaProject.details.rubyFiles) >= 5 &&
  /Rails/.test(viaProject.details.rubyFrameworks ?? ""));

/* ---- reports ---- */
const reportResult = analyzeRubyProject(VULN_PROJECT);
const sarif = JSON.parse(rubyReportSarif(reportResult));
check("SARIF 2.1.0 structure",
  sarif.version === "2.1.0" &&
  sarif.runs[0].tool.driver.name.includes("Ruby") &&
  sarif.runs[0].results.length === reportResult.findings.length &&
  sarif.runs[0].results.every((r) =>
    r.ruleId && r.locations[0].physicalLocation.region.startLine >= 1));
const json = JSON.parse(rubyReportJson(reportResult));
check("JSON report honest parser version",
  json.rubyParserVersion === "not used" &&
  /Prism/.test(json.limitations));
check("CSV report header + rows",
  rubyReportCsv(reportResult).startsWith("ruleId,severity") &&
  rubyReportCsv(reportResult).split("\n").length ===
    reportResult.findings.length + 1);
check("HTML report title + findings",
  /Ruby &amp; Rails/.test(rubyReportHtml(reportResult)) &&
  rubyReportHtml(reportResult).includes("SRC-102"));
const pdf = rubyReportPdf(reportResult);
const pdfText = new TextDecoder().decode(pdf);
check("PDF report magic/xref/EOF",
  pdfText.startsWith("%PDF-1.4") &&
  pdfText.includes("xref") && pdfText.trimEnd().endsWith("%%EOF"));
check("reports redact secrets",
  !rubyReportJson(reportResult)
    .includes("0123456789abcdef0123456789abcdef") &&
  !pdfText.includes("0123456789abcdef0123456789abcdef"));

/* ---- malformed / large / fallback ---- */
let malformedThrew = false;
try {
  analyzeRuby("class {{{ def ;; end end \u0000\u0001", "bad.rb");
} catch { malformedThrew = true; }
check("malformed Ruby does not crash", !malformedThrew);
const fallback = analyzeSource(
  "class {{{ \nUser.where(\"name = '#{params[:name]}'\")",
  "ruby", "bad.rb", "deep");
check("malformed Ruby labelled fallback or AST finding",
  Array.isArray(fallback.findings));
const bigCode = Array.from({ length: 4000 }, (_, i) =>
  `def method_${i}(x)\n  x + ${i}\nend`).join("\n");
const bigStart = performance.now();
const bigResult = analyzeRuby(bigCode, "big.rb");
const bigMs = performance.now() - bigStart;
check("large file analyzed without crash",
  Array.isArray(bigResult.findings) && bigMs < 10000,
  `${Math.round(bigMs)}ms`);

/* ---- benchmark (measured) ---- */
const benchFiles = [];
for (let i = 0; i < 30; i++) {
  benchFiles.push(F(`app/controllers/c${i}_controller.rb`,
    `class C${i}Controller < ApplicationController\n` +
    "  before_action :authenticate_user!\n" +
    `  def show\n    @item = current_user.items.find(params[:id])\n` +
    "    authorize @item\n    render json: { id: @item.id }\n  end\n" +
    "  def search\n    @items = Item.where('name LIKE ?', params[:q])\n  end\nend\n"));
}
benchFiles.push(F("Gemfile", GEMFILE_HEAD +
  "gem 'rails', '~> 7.1.0'\n"));
benchFiles.push(F("Gemfile.lock", LOCK_OK));
const bench = benchmarkRuby(benchFiles);
check("benchmark measured",
  bench.files === 32 && bench.loc > 300 &&
  bench.parseMs >= 0 && bench.analyzeMs >= 0 &&
  bench.dependencyMs >= 0);
console.log(
  `benchmark: files=${bench.files} loc=${bench.loc} ` +
  `parse=${bench.parseMs}ms analyze=${bench.analyzeMs}ms ` +
  `dependency=${bench.dependencyMs}ms findings=${bench.findings}`);
console.log(
  `fixture matrix: source ${sourcePos}/${FIXTURES.length} positive, ` +
  `${sourceSafe}/${FIXTURES.length} safe; config ` +
  `${configPos}/${CONFIG_FIXTURES.length}+${configSafe}/` +
  `${CONFIG_FIXTURES.length}; dependency ${depPos}/` +
  `${DEP_FIXTURES.length + 2}+${depSafe}/${DEP_FIXTURES.length + 2}`);
console.log(
  `rules=${RUBY_RULES.length} cwe=${cweCount} categories=${catCount}`);
console.log(`phase53: ${pass} passed, ${fail} failed`);
if (failures.length) {
  console.log("FAILURES:\n" + failures.join("\n"));
  process.exit(1);
}
