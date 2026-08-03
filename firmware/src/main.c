/**
 * main.c — Leica Connected Camera Security Demo
 *
 * Walks through three product-security scenarios:
 *
 *   1. Secure Boot      — Ed25519 firmware signature verify/reject cycle
 *   2. TLS Telemetry    — OpenSSL TLS 1.3 context + bounded MQTT publish
 *   3. Input Validation — Two-layer command parsing with attack-input tests
 *
 * Build:  cmake -B build && cmake --build build
 * Run:    ./build/cam_security
 *
 * Dependencies: libsodium, openssl (see firmware/CMakeLists.txt)
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sodium.h>

#include "secure_boot.h"
#include "telemetry.h"
#include "input_validation.h"

/* =========================================================================
 * Helpers
 * ====================================================================== */

static void print_hex(const char *label, const uint8_t *data, size_t len)
{
    printf("  %-18s: ", label);
    for (size_t i = 0; i < len && i < 16; i++) {
        printf("%02x", data[i]);
    }
    if (len > 16) printf("... (%zu bytes total)", len);
    printf("\n");
}

static void section(const char *title)
{
    printf("\n");
    printf("╔══════════════════════════════════════════════════════════════╗\n");
    printf("║  %-60s║\n", title);
    printf("╚══════════════════════════════════════════════════════════════╝\n");
}

/* =========================================================================
 * Demo 1: Secure Boot (Ed25519 signature verification)
 * ====================================================================== */

/*
 * Simulated firmware image blob — in production this would be a full binary
 * loaded from flash. The magic bytes "LEICA_FW" plus a packed version field
 * follow the structure a real bootloader would parse.
 */
static const uint8_t MOCK_FIRMWARE[] = {
    /* Magic: "LEICA_FW" */
    0x4C, 0x45, 0x49, 0x43, 0x41, 0x5F, 0x46, 0x57,
    /* Version: 1.2.0.3 (packed BCD) */
    0x01, 0x02, 0x00, 0x03,
    /* Simulated code section */
    0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE,
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
};

static void demo_secure_boot(void)
{
    section("DEMO 1: Secure Boot  [ETSI EN 303 645 cl.5.6 / CRA Req.1(e)]");

    uint8_t pk[SECURE_BOOT_PK_BYTES];
    uint8_t sk[crypto_sign_SECRETKEYBYTES];
    uint8_t sig[SECURE_BOOT_SIG_BYTES];
    secure_boot_result_t result;

    /* Step 1 — Key generation
     * In production: sk burned into secure element at manufacture; pk fused
     * into OTP (one-time programmable) memory and read-only at runtime.
     */
    printf("\n[BOOT] Step 1: Generate Ed25519 keypair (manufacture-time only)\n");
    if (secure_boot_generate_keypair(pk, sk) != 0) {
        fprintf(stderr, "[BOOT] FATAL: keypair generation failed\n");
        return;
    }
    print_hex("Public key (pk)", pk, sizeof(pk));
    printf("  (Secret key held in secure element — not shown)\n");

    /* Step 2 — Signing (offline, by release engineering, not on the device) */
    printf("\n[BOOT] Step 2: Sign firmware image (offline release process)\n");
    printf("  Firmware size: %zu bytes\n", sizeof(MOCK_FIRMWARE));
    if (secure_boot_sign_firmware(MOCK_FIRMWARE, sizeof(MOCK_FIRMWARE), sk, sig) != 0) {
        fprintf(stderr, "[BOOT] FATAL: firmware signing failed\n");
        return;
    }
    print_hex("Signature (sig)", sig, sizeof(sig));

    /* Step 3 — Verification (bootloader at every power-on, before execution) */
    printf("\n[BOOT] Step 3: Bootloader verifies signature before execution\n");
    result = secure_boot_verify(MOCK_FIRMWARE, sizeof(MOCK_FIRMWARE), sig, pk);
    if (result == SECURE_BOOT_OK) {
        printf("  [PASS] Signature VALID => firmware accepted, booting...\n");
    } else {
        printf("  [FAIL] Signature INVALID (%s) => boot halted\n",
               secure_boot_result_str(result));
        return;
    }

    /* Step 4 — Tamper test: flip one byte and verify rejection */
    printf("\n[BOOT] Step 4: Tamper simulation (single byte flip at offset 4)\n");
    uint8_t tampered[sizeof(MOCK_FIRMWARE)];
    memcpy(tampered, MOCK_FIRMWARE, sizeof(MOCK_FIRMWARE));
    tampered[4] ^= 0xFF;  /* corrupt one byte */

    result = secure_boot_verify(tampered, sizeof(tampered), sig, pk);
    if (result != SECURE_BOOT_OK) {
        printf("  [PASS] Tamper DETECTED (%s) => boot correctly halted\n",
               secure_boot_result_str(result));
    } else {
        fprintf(stderr, "  [FAIL] Tampered firmware passed verification — BUG!\n");
    }

    /* Step 5 — Edge case: NULL / zero-length inputs must be rejected */
    printf("\n[BOOT] Step 5: Edge-case robustness checks\n");
    result = secure_boot_verify(NULL, sizeof(MOCK_FIRMWARE), sig, pk);
    printf("  NULL fw_data  => %s (expected ERR_NULL_PARAM)\n",
           secure_boot_result_str(result));

    result = secure_boot_verify(MOCK_FIRMWARE, 0, sig, pk);
    printf("  fw_len=0      => %s (expected ERR_FW_EMPTY)\n",
           secure_boot_result_str(result));

    result = secure_boot_verify(MOCK_FIRMWARE, FW_MAX_SIZE + 1, sig, pk);
    printf("  fw_len>max    => %s (expected ERR_FW_TOO_LARGE)\n",
           secure_boot_result_str(result));
}

/* =========================================================================
 * Demo 2: TLS-secured MQTT telemetry
 * ====================================================================== */

static void demo_telemetry(void)
{
    section("DEMO 2: TLS-secured MQTT  [ETSI EN 303 645 cl.5.5.4 / CRA Req.1(f)]");

    tls_mqtt_config_t cfg = {
        .broker_host      = "mqtt.leica-cloud.example.com",
        .broker_port      = 8883,
        .ca_cert_path     = "certs/ca.pem",
        .client_cert_path = "certs/device.crt",
        .client_key_path  = "certs/device.key",
    };

    printf("\n[TELEMETRY] Initialising TLS context...\n");
    if (telemetry_init_tls_context(&cfg) != 0) {
        fprintf(stderr, "[TELEMETRY] TLS init failed\n");
        return;
    }

    /* Build a camera status payload */
    cam_telemetry_t status = {
        .battery_pct      = 87,
        .wifi_rssi_dbm    = -62,
        .firmware_version = 0x01020003,  /* 1.2.0.3 */
        .sync_active      = 1,
        .uptime_seconds   = 3600,
    };
    strncpy(status.device_id, "LEICA-M11-0042", sizeof(status.device_id) - 1);
    status.device_id[sizeof(status.device_id) - 1] = '\0';

    char payload[MQTT_MAX_PAYLOAD_BYTES];
    printf("\n[TELEMETRY] Serialising status payload...\n");
    int len = telemetry_serialize_status(&status, payload, sizeof(payload));
    if (len < 0) {
        fprintf(stderr, "[TELEMETRY] Serialization failed\n");
        telemetry_cleanup();
        return;
    }
    printf("  Serialized %d bytes\n", len);

    printf("\n[TELEMETRY] Publishing status...\n");
    telemetry_publish(TELEMETRY_TOPIC_STATUS, payload, (size_t)len);

    /* Demonstrate payload size enforcement */
    printf("\n[TELEMETRY] Oversized payload test (should be rejected)...\n");
    char oversized[MQTT_MAX_PAYLOAD_BYTES + 1];
    memset(oversized, 'A', sizeof(oversized));
    oversized[sizeof(oversized) - 1] = '\0';
    int rc = telemetry_publish(TELEMETRY_TOPIC_STATUS, oversized,
                                MQTT_MAX_PAYLOAD_BYTES + 1);
    printf("  Result: %s (expected REJECTED)\n", rc == 0 ? "ACCEPTED" : "REJECTED");

    telemetry_cleanup();
}

/* =========================================================================
 * Demo 3: Input validation
 * ====================================================================== */

/*
 * Test vector set covering:
 *   - Normal accepted commands
 *   - Unknown command (deny-by-default)
 *   - Path traversal in device-ID field (blocked by validate_device_id)
 *   - Shell-metacharacter injection (rejected at transport layer)
 *   - Non-printable / control character injection
 *   - Excessively long message
 */
static const struct {
    const char *description;
    const char *msg;        /* may contain \x00 / control chars — use msg_len */
    size_t      msg_len;    /* explicit length */
} TEST_VECTORS[] = {
    { "Valid SYNC_START",
      "SYNC_START:LEICA-M11-0042:1.2.3",  31 },
    { "Valid STATUS_REQUEST (no params)",
      "STATUS_REQUEST",                    14 },
    { "Valid FW_UPDATE",
      "FW_UPDATE:1.3.0",                   15 },
    { "Unknown command (deny-by-default)",
      "DELETE_ALL:*",                      12 },
    { "Path traversal in device-ID",
      "SYNC_START:../../../etc/passwd:1.0.0", 37 },
    { "Shell metachar injection (;)",
      "SYNC_START:LEICA-M11-0042;reboot",  33 },
    { "Non-printable / control chars",
      "SYNC_START:\x01\x02\x03",           14 },
    { "Empty message",
      "",                                   0  },
};

#define NUM_TEST_VECTORS (sizeof(TEST_VECTORS) / sizeof(TEST_VECTORS[0]))

static void demo_input_validation(void)
{
    section("DEMO 3: Input Validation  [ETSI EN 303 645 cl.5.6 / IEC 62443 SR 3.5]");

    printf("\n%-45s  %-15s  %s\n",
           "Test case", "Parse layer", "App layer (device_id)");
    printf("%-45s  %-15s  %s\n",
           "---------", "-----------", "--------------------");

    for (size_t i = 0; i < NUM_TEST_VECTORS; i++) {
        parsed_command_t cmd;
        memset(&cmd, 0, sizeof(cmd));

        int parse_rc = validate_and_parse_command(
            TEST_VECTORS[i].msg,
            TEST_VECTORS[i].msg_len,
            &cmd);

        const char *parse_result = (parse_rc == 0) ? "ACCEPTED" : "REJECTED";
        const char *app_result   = "N/A";
        char app_buf[32];

        /* Application layer: validate domain-specific fields */
        if (parse_rc == 0 && cmd.type == CMD_SYNC_START && cmd.param_count >= 1) {
            size_t id_len = strlen(cmd.params[0]);
            int app_rc = validate_device_id(cmd.params[0], id_len);
            snprintf(app_buf, sizeof(app_buf), "%s",
                     app_rc == 0 ? "ACCEPTED" : "REJECTED");
            app_result = app_buf;
        }

        printf("%-45s  %-15s  %s\n",
               TEST_VECTORS[i].description, parse_result, app_result);
    }

    /* Explicit fw-version format checks */
    printf("\n[VALIDATION] Firmware version string tests:\n");
    const char *ver_cases[] = { "1.2.3", "0.0.0", "99.99.9999",
                                 "1.2.3extra", "1.2", "1.-1.0",
                                 "999.0.0", NULL };
    for (int i = 0; ver_cases[i]; i++) {
        int rc = validate_fw_version_string(ver_cases[i], strlen(ver_cases[i]));
        printf("  %-18s => %s\n", ver_cases[i], rc == 0 ? "VALID" : "INVALID");
    }
}

/* =========================================================================
 * Entry point
 * ====================================================================== */

int main(void)
{
    printf("╔══════════════════════════════════════════════════════════════╗\n");
    printf("║  Leica Connected Camera — Product Security Demo              ║\n");
    printf("║  CRA / IEC 62443 / ETSI EN 303 645                          ║\n");
    printf("╚══════════════════════════════════════════════════════════════╝\n");

    /* libsodium must be initialised before any crypto operation */
    if (sodium_init() < 0) {
        fprintf(stderr, "FATAL: libsodium initialisation failed\n");
        return 1;
    }
    printf("\n[MAIN] libsodium %s initialised\n", sodium_version_string());

    demo_secure_boot();
    demo_telemetry();
    demo_input_validation();

    printf("\n[MAIN] All demos complete.\n\n");
    return 0;
}
