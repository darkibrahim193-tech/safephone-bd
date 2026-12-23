# Cryptography & Post-Quantum Readiness (Phase 26)

Developer: DARK IBRAHIM · SafePhone BD v2.0.0 · local only.

## Implemented (web/PWA, WebCrypto only)

- **AES-256-GCM** authenticated encryption with a versioned,
  algorithm-agile JSON envelope (`product`, `kind`, `version`,
  `alg`, `keyId`, unique random 96-bit `nonce`, `ciphertext`
  including the GCM tag, optional AAD label bound into the
  additional authenticated data). Tag failure is a clean
  `decryption-failed` error; no partial plaintext is returned.
  Unknown versions and non-approved algorithms are rejected
  (downgrade protection).
- **Password-based encryption**: PBKDF2-HMAC-SHA256 (600,000
  iterations default, 100,000 policy minimum enforced on decrypt
  too), 128-bit random salt, then AES-256-GCM.
- **HKDF** (RFC 5869) and **SHA-256/384/512** (FIPS 180-4).
- **Signatures**: ECDSA P-256/SHA-256; Ed25519 only where the
  platform genuinely supports it (capability-detected by an
  actual key generation, never faked). Phase 20 plugin packages
  (raw Ed25519 key/signature over the canonical payload) verify
  through the same path.
- **Key management**: registry with purpose (encrypt/sign/auth),
  algorithm, version, status (active/rotated/revoked), expiry,
  usage count, trust flag and public-key fingerprint. Rotation
  creates a new version; rotated encryption keys are
  decrypt-only; revoked keys are blocked for all use; expired
  keys cannot encrypt/sign. Keys are **non-extractable**
  CryptoKey objects; private/symmetric key export is refused by
  design. Public keys (SPKI) can be exported/imported for trust
  decisions.
- **Key storage**: where IndexedDB is available, CryptoKey
  objects are persisted via structured clone (key material is
  never serialized by app code and never placed in
  localStorage). Otherwise keys are session-only and the UI
  states the mode. Browser-managed keys are **not**
  hardware-backed. Android Keystore AES-256-GCM (Phase 06) is a
  separate platform mechanism; no hardware claim is made for
  the web build.
- **Signed manifests**: Phase 18 evidence hash-manifests and
  SHA256SUMS-style release manifests can be signed (canonical
  JSON payload) and verified. Mathematical validity and key
  trust are reported separately — a valid signature from an
  untrusted key is not trusted. Original evidence is never
  modified.
- **Algorithm policy**: approved (AES-256-GCM, HKDF-SHA-256,
  PBKDF2-HMAC-SHA256, ECDSA-P256-SHA256, Ed25519 where
  supported, SHA-2), blocked (MD5, SHA-1 for new use, DES, 3DES,
  RC4, AES-ECB, RSA-1024), not-implemented (below).
- **Crypto audit engine** (CRY-001…014, CRY-020/021): scans
  pasted code/config and the own key registry for weak
  algorithms, Math.random, hardcoded-secret patterns (evidence
  redacted), small RSA keys, CBC without authentication, fixed
  IV/nonce patterns, disabled TLS verification, JWT alg=none,
  weak curves and weak PBKDF2 iteration counts. Confirmed vs
  heuristic is labelled.

## Not implemented — stated plainly

- **ChaCha20-Poly1305** and **Argon2id** are not in WebCrypto
  and no audited offline library for them exists in this
  repository. They are not implemented; AES-256-GCM and
  PBKDF2-HMAC-SHA256 are used instead.
- **ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205)**
  are not implemented in the browser build. The app is **not
  quantum-safe** and must not be labelled as such.

## Post-quantum readiness assessment

Parameter sets and sizes (from the FIPS standards) are in
`web/src/crypto.ts` (`PQC_READINESS`) and shown in the UI:
ML-KEM-512/768/1024 (public keys 800/1184/1568 B), ML-DSA-44/65/87
(signatures 2420/3309/4627 B), SLH-DSA-128s/128f/192s/256s
(signatures 7856–29792 B). Library candidates to evaluate:
OpenSSL 3.5+ (ML-KEM/ML-DSA/SLH-DSA), BoringSSL
(X25519MLKEM768 TLS), liboqs, RustCrypto `ml-kem`/`ml-dsa`
crates. Maturity, maintenance, ARM64 support, memory/CPU and
binary size must be verified before adoption; no PQC benchmark
is claimed because nothing is implemented.

## Hybrid design assessment

No custom hybrid protocol will be invented. If hybrid key
establishment is adopted later it must be a standardized
construction through a maintained library (the deployed pattern
is TLS X25519MLKEM768), with documented algorithm combinations,
downgrade protection and key separation. The envelope and
signature formats already carry `alg` + `keyId` + `version`
with downgrade rejection, so PQC algorithms can be added
without breaking existing data. Candidate path: audited
ML-KEM/ML-DSA in the Rust core first (native + WASM),
benchmarked on ARM64, before any web UI claim; Android
Conscrypt/BoringSSL PQC availability to be evaluated on the
target device. No hardware attestation is claimed.

## Benchmarks

`benchmarkCrypto()` measures AES-256-GCM encrypt/decrypt
(1 KB / 1 MB), SHA-256 (1 MB), ECDSA P-256 sign/verify and
PBKDF2 (600,000 iterations) in the current runtime. Figures are
host/browser measurements only — never ARM64 or phone claims.
