# leica-connected-cam-security

A self-contained **Secure SDLC / Security-by-Design** demo modelling the product-security workflow
for a Leica connected camera (camera device ↔ companion app ↔ cloud, à la Leica FOTOS).

Each component maps explicitly to **CRA**, **IEC 62443**, and **ETSI EN 303 645** requirements.

---

## Quick start (Linux)

```bash
# Install system dependencies (Ubuntu/Debian)
sudo apt-get install cmake gcc pkg-config libsodium-dev libssl-dev

# Build, run demo, generate SBOM, run vuln scan — all in one step
chmod +x scripts/setup_and_run.sh
./scripts/setup_and_run.sh
```

Or manually:

```bash
cd firmware
cmake -B build && cmake --build build
./build/cam_security
```

Expected output: 

```
╔══════════════════════════════════════════════════════════════╗
║  Leica Connected Camera — Product Security Demo              ║
║  CRA / IEC 62443 / ETSI EN 303 645                          ║
╚══════════════════════════════════════════════════════════════╝

[MAIN] libsodium 1.0.18 initialised

╔══════════════════════════════════════════════════════════════╗
║  DEMO 1: Secure Boot  [ETSI EN 303 645 cl.5.6 / CRA Req.1(e)]
╚══════════════════════════════════════════════════════════════╝

[BOOT] Step 1: Generate Ed25519 keypair (manufacture-time only)
  Public key (pk)   : 3a7f1c2e...
[BOOT] Step 2: Sign firmware image (offline release process)
  Firmware size: 32 bytes
  Signature (sig)   : 4b8e2d1f...
[BOOT] Step 3: Bootloader verifies signature before execution
  [PASS] Signature VALID => firmware accepted, booting...
[BOOT] Step 4: Tamper simulation (single byte flip at offset 4)
  [PASS] Tamper DETECTED (BAD_SIGNATURE) => boot correctly halted
...
```

---

## Project structure

```
leica-connected-cam-security/
├── firmware/
│   ├── CMakeLists.txt          # CMake build (hardened compiler flags)
│   └── src/
│       ├── main.c              # Demo entry point — runs all three demos
│       ├── secure_boot.{h,c}   # Ed25519 firmware signature verify (libsodium)
│       ├── telemetry.{h,c}     # TLS 1.3 MQTT channel (OpenSSL SSL_CTX)
│       └── input_validation.{h,c}  # Command parsing, allowlisting, bounds checks
├── threat-model/
│   └── THREAT_MODEL.md         # STRIDE analysis, DFD, standards mapping
├── sbom/
│   ├── sbom.cdx.json           # Sample CycloneDX 1.4 SBOM
│   ├── .grype.yaml             # Grype suppression list (triaged findings)
│   ├── grype-scan-results.json # Sample scan output with triage notes
│   └── VULNERABILITY_TRIAGE.md # Triage process + open findings
├── scripts/
│   └── setup_and_run.sh        # One-shot build + SBOM + scan + demo
└── .github/
    └── workflows/
        └── security.yml        # GitHub Actions DevSecOps pipeline
```

---

## Component 1: Firmware simulation (`firmware/`)

### What it does

| Module | Concept | Lines |
|---|---|---|
| `secure_boot.c` | Ed25519 signature verification before "booting" firmware | ~80 |
| `telemetry.c` | OpenSSL TLS 1.3 context with mTLS, AEAD ciphers, bounded payload publish | ~120 |
| `input_validation.c` | Deny-by-default command parsing; rejects control chars, path traversal, oversized params | ~130 |

### Secure boot (`secure_boot.c`)

Uses **libsodium `crypto_sign_*`** (Ed25519) — not toy code:

```c
// Verification: constant-time, rejects any byte flip
secure_boot_result_t result = secure_boot_verify(fw_data, fw_len, sig, public_key);
if (result != SECURE_BOOT_OK) {
    // boot halted — never execute untrusted code
}
```

- Constant-time comparison (no timing side-channel)
- Detached signature (sig is stored separately from firmware blob)
- Tamper test in `main.c` flips one byte and shows rejection

**Standards:** ETSI EN 303 645 §5.6 + §5.7; IEC 62443-4-2 SR 3.4; CRA Art. 10(1)(e)

### TLS telemetry (`telemetry.c`)

```c
SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);  // no fallback to TLS 1.2
SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256");
SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
```

- **TLS 1.3 only** — no fallback to older versions
- **AEAD ciphers only** — AES-256-GCM and ChaCha20-Poly1305
- **Mutual TLS** — device presents its certificate; broker is verified against CA
- Payload serialized with `snprintf` (no sprintf/strcpy); hard size limit enforced before publish

**Standards:** ETSI EN 303 645 §5.5.4; IEC 62443-4-2 SR 4.3; CRA Art. 10(1)(f)

### Input validation (`input_validation.c`)

Two-layer design:

**Layer 1 — Transport parser** (`validate_and_parse_command`):
- Rejects messages exceeding `MSG_MAX_LEN`
- Scans every byte: non-printable / control chars → immediate reject
- Command token checked against **allowlist** (deny-by-default)
- Each parameter bounded to `PARAM_MAX_LEN`

**Layer 2 — Application validators** (`validate_device_id`, `validate_fw_version_string`):
- `device_id`: only `[A-Za-z0-9-]` — blocks path traversal, shell metacharacters
- `fw_version`: strict `MAJOR.MINOR.PATCH` format with component range checks + trailing-garbage detection

Demo test vectors include: path traversal (`../../../etc/passwd`), shell injection (`;reboot`), control characters (`\x01\x02\x03`), unknown commands.

**Standards:** ETSI EN 303 645 §5.6.1; IEC 62443-4-2 SR 3.5; CRA Art. 10(1)(b); OWASP IoT Top 10

### Compiler hardening (`CMakeLists.txt`)

```cmake
-Wall -Wextra -Werror              # fail on warnings
-fstack-protector-strong           # stack canaries
-D_FORTIFY_SOURCE=2                # glibc buffer-overflow detection
-Wformat=2 -Wformat-security       # format-string safety
-fPIE / -pie                       # ASLR-compatible PIE
-Wl,-z,relro -Wl,-z,now           # read-only GOT after startup
```

**Standards:** IEC 62443-4-1 SI-1 (secure coding standards); CRA Art. 10(1)(b)

---

## Component 2: Threat model (`threat-model/THREAT_MODEL.md`)

- ASCII/text DFD: Camera ↔ Companion App ↔ Leica Cloud with trust boundaries
- **6 data flows**, **16 STRIDE threats** across all flows
- Each threat mapped to: CRA Essential Requirement, ETSI EN 303 645 clause, IEC 62443-4-2 SR
- Risk matrix (Likelihood × Impact) and prioritised backlog
- Gap analysis: what is NOT implemented (BLE LESC, secure element, anti-rollback OTP counter)

---

## Component 3: SBOM + Vulnerability Management (`sbom/`)

### Generating the SBOM

```bash
# Install syft
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin

# Generate CycloneDX 1.4 SBOM
syft dir:. --output cyclonedx-json=sbom/sbom-generated.cdx.json

# Also generate SPDX (for legal / procurement toolchains)
syft dir:. --output spdx-json=sbom/sbom-generated.spdx.json
```

### Running the vulnerability scan

```bash
# Install grype
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin

# Scan (with suppression of triaged/not-reachable findings)
grype sbom:sbom/sbom-generated.cdx.json \
    --config sbom/.grype.yaml \
    --output table
```

### Triage process (summarised from `sbom/VULNERABILITY_TRIAGE.md`)

| Step | Action |
|---|---|
| 1. Find | `grype` scans every push; CI fails on Critical/High |
| 2. Assess | Is the vulnerable code path reachable from the device's attack surface? |
| 3. Score | CVSS 3.1 base × context modifiers (AV, PR, reachability) |
| 4. Decide | Fix (upgrade dep) / Mitigate (config change) / Accept (document + ticket) |
| 5. Track | Entry in `VULNERABILITY_TRIAGE.md` + ticket; CI suppression in `.grype.yaml` |
| 6. SLA | Critical: 72h / High: 7d / Medium: 30d |

**Current findings:** 2 open (CVE-2023-5363, CVE-2024-0727 — both assessed as not reachable in our code paths). See `sbom/VULNERABILITY_TRIAGE.md` for full detail.

**Standards:** CRA Art. 13(6) (vulnerability disclosure); IEC 62443-4-1 DM-5; ETSI EN 303 645 §5.11

---

## Component 4: CI/CD DevSecOps Pipeline (`.github/workflows/security.yml`)

Four jobs run on every push:

```
push / PR
    │
    ├─► build        — CMake with hardened flags; clang-tidy static analysis
    │
    ├─► sbom         — syft generates CycloneDX + SPDX SBOMs; artifacts uploaded
    │
    ├─► vuln-scan    — grype scans SBOM; build FAILS on Critical/High findings
    │                  (suppressions require ticket in VULNERABILITY_TRIAGE.md)
    │
    └─► smoke-test   — runs demo binary; asserts expected output strings
```

The pipeline is **actually runnable** — push to GitHub and all four jobs execute.

**Standards:** IEC 62443-4-1 SM-4, DM-4, DM-5; CRA Art. 13(8) (vulnerability handling policy)

---

## What I would do differently / extend for production

| Area | Current demo | Production extension |
|---|---|---|
| **Secure element** | Keys in RAM for demo | Private key in hardware SE (STSAFE-A, ATECC608) — never exportable |
| **Anti-rollback** | Not implemented | Monotonic OTP counter fused at boot; reject signed-but-older firmware |
| **BLE security** | Not modelled | LE Secure Connections (LESC) + OOB pairing; ETSI EN 303 645 §5.5.4 |
| **Attestation** | Not implemented | Remote attestation (TPM / ARM TrustZone) to prove firmware integrity to cloud |
| **Encrypted storage** | Not implemented | Flash encryption (AES-256-XTS) for sensitive config, device keys, user data |
| **SBOM provenance** | syft heuristic | Build-time SBOM generated from exact package manager lock files (Conan, vcpkg) |
| **Fuzzing** | Not implemented | AFL++ / libFuzzer corpus for `input_validation.c` and command parser |
| **Pen test** | Not in scope | Hardware fault injection (EM glitching) on bootloader; BLE fuzzing |
| **IEC 62443-4-1 full SDLC** | Partial (pipeline + threat model) | Full SAD document, security test plans, code review checklist per SM-2 through SM-13 |

---

## Standards reference card

| Standard | Clause / Requirement | Where implemented |
|---|---|---|
| ETSI EN 303 645 | §5.3 — Firmware update security | secure_boot + CI pipeline |
| ETSI EN 303 645 | §5.5.4 — Strong cryptography + TLS | telemetry.c (TLS 1.3 mTLS) |
| ETSI EN 303 645 | §5.6 — Minimize attack surface | input_validation.c; deny-by-default |
| ETSI EN 303 645 | §5.7 — Software integrity | secure_boot.c |
| ETSI EN 303 645 | §5.11 — Easy to update securely | CI SBOM + vuln scan gate |
| CRA Art. 10(1)(b) | No known exploitable vulns | grype scan + VULNERABILITY_TRIAGE.md |
| CRA Art. 10(1)(e) | Integrity of updates | Ed25519 secure boot |
| CRA Art. 10(1)(f) | Secure communication | TLS 1.3 / AEAD / mTLS |
| CRA Art. 13(6) | Vulnerability handling | SBOM + triage + CI gate |
| CRA Annex II §2 | SBOM obligation | sbom/sbom.cdx.json (CycloneDX 1.4) |
| IEC 62443-4-2 | SR 2.1 — Authorization | command allowlist; mTLS auth |
| IEC 62443-4-2 | SR 3.4 — SW integrity | secure_boot.c |
| IEC 62443-4-2 | SR 3.5 — Input validation | input_validation.c |
| IEC 62443-4-2 | SR 4.3 — Cryptography | libsodium Ed25519; OpenSSL TLS 1.3 |
| IEC 62443-4-1 | DM-4/5 — Dependency mgmt | syft SBOM; grype scan |
| IEC 62443-4-1 | SI-1 — Secure coding | CMake hardened flags; -Werror |

---

## Dependencies

| Library | Version | Purpose | License |
|---|---|---|---|
| libsodium | 1.0.18 | Ed25519 signing/verification | ISC |
| OpenSSL | 3.0.x | TLS 1.3 context (telemetry) | Apache 2.0 |
| CMake | 3.16+ | Build system | BSD |
| syft | latest | SBOM generation | Apache 2.0 |
| grype | latest | Vulnerability scanning | Apache 2.0 |
