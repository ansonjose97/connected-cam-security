# Threat Model — Leica Connected Camera Companion System

**Version:** 1.0
**Date:** 2026-08-03
**Scope:** Camera device (firmware) ↔ Companion mobile app ↔ Leica Cloud backend
**Methodology:** STRIDE
**Standards mapped:** CRA (EU 2024/2847), ETSI EN 303 645 (2020), IEC 62443-4-2

---

## 1. System Overview

```
┌──────────────────────────────────────────────────────────────────┐
│                     TRUST BOUNDARY: Device                        │
│                                                                   │
│  ┌─────────────────────────────────────────────┐                 │
│  │  Leica Camera (Embedded Linux / RTOS)        │                 │
│  │                                               │                 │
│  │  ┌───────────┐   ┌────────────┐              │                 │
│  │  │  Bootloader│   │ Application│              │                 │
│  │  │ (secure    │   │ Firmware   │              │                 │
│  │  │  boot)     │   │            │              │                 │
│  │  └─────┬─────┘   └─────┬──────┘              │                 │
│  │        │               │                      │                 │
│  │  ┌─────▼───────────────▼──────────────────┐  │                 │
│  │  │      Secure Channel Manager             │  │                 │
│  │  │  (TLS 1.3 / MQTT / BLE L2CAP)          │  │                 │
│  │  └──────────────┬─────────────────────────┘  │                 │
│  └─────────────────│─────────────────────────────┘                 │
└─────────────────────│──────────────────────────────────────────────┘
                      │  Wi-Fi / BLE (untrusted medium)
                      │
         ─ ─ ─ ─ ─ ─ ┼ ─ ─ ─ ─ ─ ─ ─ TRUST BOUNDARY: Network ─ ─ ─
                      │
              ┌───────▼────────────────────────────────┐
              │  Leica FOTOS Companion App (iOS/Android) │
              │  (partially trusted — user-controlled)   │
              └───────┬──────────────────────────────────┘
                      │  HTTPS / TLS 1.3 / REST + WebSockets
                      │
         ─ ─ ─ ─ ─ ─ ┼ ─ ─ ─ ─ ─ ─ ─ TRUST BOUNDARY: Internet ─ ─
                      │
              ┌───────▼────────────────────────────────┐
              │  Leica Cloud Backend                     │
              │  (MQTT broker / REST API / storage)      │
              │  (trusted — operator-controlled)         │
              └──────────────────────────────────────────┘
```

### Data Flows

| ID  | From            | To              | Transport              | Data                        |
|-----|-----------------|-----------------|------------------------|-----------------------------|
| DF1 | Bootloader      | Flash/OTP       | Internal bus (on-chip) | Firmware image + signature  |
| DF2 | Camera          | Companion App   | BLE / Wi-Fi (TLS)      | Status, telemetry, previews |
| DF3 | Companion App   | Camera          | BLE / Wi-Fi (TLS)      | Commands (sync, FW update)  |
| DF4 | Camera          | Leica Cloud     | Wi-Fi / TLS 1.3 / MQTT | Telemetry, sync data        |
| DF5 | Leica Cloud     | Camera          | Wi-Fi / TLS 1.3 / MQTT | Firmware update packages    |
| DF6 | Release Eng.    | Firmware binary | Offline                | Ed25519 signature           |

---

## 2. STRIDE Threat Analysis

### DF1 — Bootloader reads firmware from flash

| # | STRIDE Category | Threat | Impact | Mitigation | Standard Ref |
|---|----------------|--------|--------|------------|-------------|
| T1 | **Tampering** | Attacker with physical access modifies firmware binary in flash | Arbitrary code execution on device | Ed25519 signature verification before any execution (see `secure_boot.c`) | ETSI EN 303 645 §5.6.1; IEC 62443-4-2 SR 3.4 |
| T2 | **Repudiation** | Malicious firmware installed; origin cannot be determined | Inability to trace supply-chain compromise | Signed firmware + audit log of update events in the cloud | IEC 62443-4-1 DM-4 |
| T3 | **Elevation of Privilege** | Bootloader vulnerability allows untrusted code to run | Full device compromise | Bootloader verified by ROM (chain of trust); bootloader itself is read-only | CRA Annex I §1(e); IEC 62443-4-2 CR 3.4 |

**CRA Essential Requirements:** Art. 10(1)(b) — secure-by-default configuration; Art. 10(1)(e) — integrity of updates.

---

### DF2 — Camera → Companion App (BLE/Wi-Fi telemetry)

| # | STRIDE Category | Threat | Impact | Mitigation | Standard Ref |
|---|----------------|--------|--------|------------|-------------|
| T4 | **Spoofing** | Malicious device impersonates the camera | App connects to attacker device, leaks credentials | Device certificate (mTLS) presented at TLS handshake; app pins expected device cert or CA | ETSI EN 303 645 §5.5.4; CRA Art. 10(1)(f) |
| T5 | **Information Disclosure** | Wi-Fi traffic sniffed; preview images or location data exfiltrated | Privacy violation (GDPR); product leak | TLS 1.3 with AEAD ciphers; BLE pairing with LESC (LE Secure Connections) | ETSI EN 303 645 §5.5.4 |
| T6 | **Denial of Service** | Flooding the BLE/Wi-Fi interface causes battery drain / crash | Device unavailability | Rate-limiting on connection attempts; watchdog reset on hang | ETSI EN 303 645 §5.7 |

---

### DF3 — Companion App → Camera (commands)

| # | STRIDE Category | Threat | Impact | Mitigation | Standard Ref |
|---|----------------|--------|--------|------------|-------------|
| T7 | **Tampering** | Attacker replays old command (e.g. FW_UPDATE with older version) | Downgrade attack; reintroduce known-vulnerable firmware | MQTT message includes monotonic sequence number + timestamp; verify at receiver | ETSI EN 303 645 §5.3.13 (anti-rollback) |
| T8 | **Elevation of Privilege** | Unauthenticated app sends FW_UPDATE command | Arbitrary firmware installation | Command requires mTLS client authentication + command-level auth token; OTA signed payload verified by secure boot | IEC 62443-4-2 SR 2.1 (User authentication) |
| T9 | **Tampering** | Malformed / injected command message crashes firmware parser | DoS / code execution via parser vulnerability | `validate_and_parse_command` enforces allowlist, size limits, no control chars (see `input_validation.c`) | IEC 62443-4-2 SR 3.5 (Input validation) |
| T10 | **Spoofing** | MITM between app and camera injects commands | Attacker controls camera | Mutual TLS authentication both directions | ETSI EN 303 645 §5.5.4 |

---

### DF4 — Camera → Leica Cloud (MQTT telemetry)

| # | STRIDE Category | Threat | Impact | Mitigation | Standard Ref |
|---|----------------|--------|--------|------------|-------------|
| T11 | **Information Disclosure** | MQTT traffic intercepted (e.g. rogue Wi-Fi hotspot) | User location / usage patterns leaked | TLS 1.3 tunnel; QoS-1 MQTT only inside the TLS session; no plaintext fallback | ETSI EN 303 645 §5.5.4; CRA Art. 10(1)(f) |
| T12 | **Spoofing** | Rogue server presents fake MQTT broker certificate | Device trusts attacker, leaks data or accepts malicious commands | Server cert verified against pinned CA; `SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT` (see `telemetry.c`) | ETSI EN 303 645 §5.5.4 |
| T13 | **Denial of Service** | Cloud broker unreachable — device stuck in retry loop | Battery drain; loss of remote management | Exponential back-off with jitter; local storage buffer; independent OTA path | ETSI EN 303 645 §5.7 |

---

### DF5 — Leica Cloud → Camera (OTA firmware update)

| # | STRIDE Category | Threat | Impact | Mitigation | Standard Ref |
|---|----------------|--------|--------|------------|-------------|
| T14 | **Tampering** | Update package modified in transit or in cloud storage | Malicious firmware installed | Firmware signature verified by bootloader using OTP public key before flashing; transport also protected by TLS | ETSI EN 303 645 §5.3.1–5.3.13; CRA Art. 10(1)(e) |
| T15 | **Repudiation** | Cloud cannot prove which version was pushed to which device | Liability gap after incident | OTA events logged with device ID, firmware hash, and timestamp in immutable cloud audit trail | IEC 62443-4-1 SM-9 (Patch management process) |
| T16 | **Elevation of Privilege** | OTA update mechanism exploited to bypass secure boot | Full device compromise | OTA payload = signed firmware blob; bootloader always verifies before execution regardless of update path | CRA Annex I §1(e); IEC 62443-4-2 SR 3.4 |

---

## 3. Risk Prioritisation

| Threat | Likelihood | Impact | Risk | Priority |
|--------|-----------|--------|------|----------|
| T1 (Firmware tampering in flash) | Medium (physical access needed) | Critical | High | P1 |
| T7 (Firmware downgrade) | Medium | Critical | High | P1 |
| T4 (Device spoofing) | Medium | High | High | P1 |
| T9 (Command injection) | High (exposed over Wi-Fi) | High | High | P1 |
| T11 (MQTT traffic interception) | Medium | Medium | Medium | P2 |
| T13 (Cloud DoS) | Low | Medium | Low | P3 |
| T2 (Repudiation) | Low | Medium | Low | P3 |

---

## 4. Mapping to Standards

### CRA Essential Requirements (Annex I, Part I)

| Req | Description | Threats addressed | Implementation |
|-----|-------------|-------------------|----------------|
| 1(b) | No known exploitable vulnerabilities at delivery | T9 | SBOM + grype scan in CI; input validation |
| 1(e) | Integrity of updates | T1, T7, T14, T16 | Ed25519 secure boot + anti-rollback sequence number |
| 1(f) | Secure communication | T4, T5, T10, T11, T12 | TLS 1.3 mTLS; no plaintext fallback |
| 1(g) | Minimal attack surface | T3, T6, T8, T9 | Command allowlist; rate-limiting; mTLS auth |
| 1(j) | Logging capability | T2, T15 | Cloud audit log; local boot event log |

### ETSI EN 303 645

| Clause | Requirement | Threats addressed |
|--------|-------------|------------------|
| 5.3.1 | Implement means to manage firmware updates | T7, T14 |
| 5.3.13 | Firmware version verification / anti-rollback | T7 |
| 5.5.4 | Use best-practice cryptography and TLS | T4, T5, T11, T12 |
| 5.6.1 | Minimize attack surface; reject unauthenticated commands | T8, T9 |
| 5.7 | Ensure software integrity on boot | T1, T3 |

### IEC 62443-4-2

| Security Requirement | Description | Threats addressed |
|----------------------|-------------|------------------|
| SR 3.4 (CR 3.4) | Software and information integrity | T1, T14, T16 |
| SR 3.5 | Input validation | T9 |
| SR 4.3 | Use of cryptography | T4, T11, T12 |
| SR 2.1 | Authorization enforcement | T8 |

---

## 5. What is NOT in scope (production extensions needed)

1. **BLE pairing security** — LE Secure Connections (LESC) / OOB pairing required (ETSI 5.5.4).
2. **Secure element / TPM** — Private key should live in hardware, not RAM.
3. **Anti-rollback counter in OTP** — monotonic counter burned to prevent version downgrade even with valid old signatures.
4. **Rate limiting / lockout** on authentication failures (ETSI 5.6.1).
5. **Network segmentation** in the cloud backend (IEC 62443-4-2 SR 5.2).
6. **Physical attack testing** (EM fault injection, glitching) against the bootloader.
