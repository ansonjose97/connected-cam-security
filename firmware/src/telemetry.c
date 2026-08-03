/**
 * telemetry.c — TLS-secured MQTT telemetry channel
 *
 * This file demonstrates the secure configuration of an OpenSSL TLS 1.3
 * context for device-to-cloud MQTT over port 8883. In a production build
 * this context would be used to wrap a TCP socket connected to the broker.
 * For the demo the socket-level connection is mocked (no live broker needed).
 *
 * Key security properties demonstrated:
 *   - TLS 1.3 enforced as minimum AND maximum version
 *   - Only AEAD cipher suites (AES-256-GCM, ChaCha20-Poly1305)
 *   - Mandatory peer certificate verification (SSL_VERIFY_PEER)
 *   - Mutual TLS: device loads its own cert + key for authentication
 *   - Bounded payload serialization via snprintf (no sprintf / strcpy)
 *   - Hard upper-bound check on payload length before publish
 */

#include "telemetry.h"

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <string.h>

/* Module-level SSL context — one per process lifetime */
static SSL_CTX *g_ssl_ctx = NULL;

/*
 * TLS 1.3 cipher suites only.
 * AES-256-GCM and ChaCha20-Poly1305 are both AEAD; both are listed in
 * ETSI EN 303 645 clause 5.5.4 as acceptable strong ciphers.
 * AES-128-GCM is omitted here to push for 256-bit keys on the device.
 */
static const char *TLS13_CIPHERSUITES =
    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";

/* -------------------------------------------------------------------------
 * Internal helpers
 * ---------------------------------------------------------------------- */

static void log_openssl_errors(const char *context)
{
    unsigned long err;
    char buf[256];
    while ((err = ERR_get_error()) != 0) {
        ERR_error_string_n(err, buf, sizeof(buf));
        fprintf(stderr, "[TELEMETRY] OpenSSL error (%s): %s\n", context, buf);
    }
}

/* -------------------------------------------------------------------------
 * Public API
 * ---------------------------------------------------------------------- */

int telemetry_init_tls_context(const tls_mqtt_config_t *cfg)
{
    if (!cfg || !cfg->broker_host) {
        fprintf(stderr, "[TELEMETRY] init: NULL config\n");
        return -1;
    }
    if (cfg->broker_port == 0) {
        fprintf(stderr, "[TELEMETRY] init: invalid broker port\n");
        return -1;
    }

    /*
     * OpenSSL 1.1+ auto-initialises via OPENSSL_init_ssl(); no need for
     * SSL_load_error_strings() / OpenSSL_add_ssl_algorithms() calls.
     */
    const SSL_METHOD *method = TLS_client_method();
    g_ssl_ctx = SSL_CTX_new(method);
    if (!g_ssl_ctx) {
        log_openssl_errors("SSL_CTX_new");
        return -1;
    }

    /*
     * Enforce TLS 1.3 as both minimum and maximum.
     * Disables fallback to TLS 1.2 / 1.1 / 1.0 / SSLv3 entirely.
     * Rationale: ETSI EN 303 645 cl. 5.5.4 — "use best practice TLS";
     *            IEC 62443-4-2 SR 4.3 — "use approved cryptographic mechanisms".
     */
    if (SSL_CTX_set_min_proto_version(g_ssl_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(g_ssl_ctx, TLS1_3_VERSION) != 1) {
        fprintf(stderr, "[TELEMETRY] Failed to set TLS 1.3 version bounds\n");
        log_openssl_errors("set_proto_version");
        SSL_CTX_free(g_ssl_ctx);
        g_ssl_ctx = NULL;
        return -1;
    }

    /* Restrict to strong AEAD cipher suites only */
    if (SSL_CTX_set_ciphersuites(g_ssl_ctx, TLS13_CIPHERSUITES) != 1) {
        fprintf(stderr, "[TELEMETRY] Failed to set TLS 1.3 cipher suites\n");
        log_openssl_errors("set_ciphersuites");
        SSL_CTX_free(g_ssl_ctx);
        g_ssl_ctx = NULL;
        return -1;
    }

    /*
     * Mandatory peer verification — the device must validate the broker's
     * certificate against the CA bundle. Prevents man-in-the-middle attacks.
     * (ETSI EN 303 645 cl. 5.5.4 — "authenticate the remote end")
     */
    SSL_CTX_set_verify(g_ssl_ctx,
                       SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       NULL /* use default verify callback */);

    /* Load CA certificate bundle for server verification */
    if (cfg->ca_cert_path) {
        if (SSL_CTX_load_verify_locations(g_ssl_ctx, cfg->ca_cert_path, NULL) != 1) {
            fprintf(stderr, "[TELEMETRY] Warning: CA cert '%s' not found "
                    "(using system store or running in demo mode)\n",
                    cfg->ca_cert_path);
            /* Non-fatal in demo: SSL_CTX_set_default_verify_paths could be called */
        }
    }

    /*
     * Mutual TLS — load device certificate and private key.
     * The device certificate is provisioned at manufacture and bound to this
     * device's identity. The broker authenticates the device via mTLS.
     */
    if (cfg->client_cert_path && cfg->client_key_path) {
        if (SSL_CTX_use_certificate_file(g_ssl_ctx,
                                          cfg->client_cert_path,
                                          SSL_FILETYPE_PEM) != 1) {
            fprintf(stderr, "[TELEMETRY] Warning: client cert not loaded (demo mode)\n");
        }
        if (SSL_CTX_use_PrivateKey_file(g_ssl_ctx,
                                         cfg->client_key_path,
                                         SSL_FILETYPE_PEM) != 1) {
            fprintf(stderr, "[TELEMETRY] Warning: client key not loaded (demo mode)\n");
        }
        /* Verify key matches cert — catches misconfiguration early */
        if (SSL_CTX_check_private_key(g_ssl_ctx) != 1) {
            fprintf(stderr, "[TELEMETRY] Warning: key/cert mismatch (demo mode)\n");
        }
    }

    printf("[TELEMETRY] TLS 1.3 context initialised\n");
    printf("[TELEMETRY]   Broker  : %s:%u\n", cfg->broker_host, cfg->broker_port);
    printf("[TELEMETRY]   Ciphers : %s\n", TLS13_CIPHERSUITES);
    printf("[TELEMETRY]   Verify  : peer certificate mandatory\n");
    printf("[TELEMETRY]   mTLS    : %s\n",
           (cfg->client_cert_path ? "enabled" : "disabled"));

    return 0;
}

int telemetry_serialize_status(const cam_telemetry_t *status,
                                char *buf, size_t buf_len)
{
    if (!status || !buf || buf_len == 0) {
        fprintf(stderr, "[TELEMETRY] serialize: NULL parameter\n");
        return -1;
    }

    /*
     * Use snprintf — guaranteed not to overflow buf.
     * Note: we explicitly cast uint8_t fields to unsigned int for %u,
     * and cast the signed rssi to int for %d, to avoid undefined printf behaviour.
     */
    int written = snprintf(buf, buf_len,
        "{"
        "\"device_id\":\"%s\","
        "\"battery_pct\":%u,"
        "\"wifi_rssi_dbm\":%d,"
        "\"fw_version\":\"0x%08X\","
        "\"sync_active\":%s,"
        "\"uptime_s\":%u"
        "}",
        status->device_id,
        (unsigned int)status->battery_pct,
        (int)status->wifi_rssi_dbm,
        (unsigned int)status->firmware_version,
        status->sync_active ? "true" : "false",
        (unsigned int)status->uptime_seconds);

    if (written < 0) {
        fprintf(stderr, "[TELEMETRY] serialize: snprintf encoding error\n");
        return -1;
    }
    if ((size_t)written >= buf_len) {
        fprintf(stderr, "[TELEMETRY] serialize: output truncated "
                "(%d bytes needed, %zu available)\n", written, buf_len);
        /* Zero the buffer to avoid a partial/malformed JSON payload going out */
        memset(buf, 0, buf_len);
        return -1;
    }

    return written;
}

int telemetry_publish(const char *topic, const char *payload, size_t payload_len)
{
    if (!topic || !payload) {
        fprintf(stderr, "[TELEMETRY] publish: NULL parameter\n");
        return -1;
    }

    /* Hard upper-bound check before touching the network */
    if (payload_len > MQTT_MAX_PAYLOAD_BYTES) {
        fprintf(stderr, "[TELEMETRY] publish: payload too large "
                "(%zu bytes, max %u)\n", payload_len, MQTT_MAX_PAYLOAD_BYTES);
        return -1;
    }

    if (!g_ssl_ctx) {
        fprintf(stderr, "[TELEMETRY] publish: TLS context not initialised "
                "(call telemetry_init_tls_context first)\n");
        return -1;
    }

    /*
     * In a full implementation:
     *   1. Create a TCP socket and connect to cfg->broker_host:broker_port.
     *   2. Wrap the socket in SSL_new(g_ssl_ctx).
     *   3. SSL_set_fd() + SSL_connect() -> TLS handshake.
     *   4. Build an MQTT CONNECT packet and SSL_write() it.
     *   5. Build an MQTT PUBLISH packet and SSL_write() it.
     *   6. SSL_shutdown() + close(fd).
     *
     * For the demo we print the channel configuration and payload so the
     * interviewer can see exactly what would be sent over the secure channel.
     */
    printf("[TELEMETRY] [MOCK PUBLISH]\n");
    printf("[TELEMETRY]   Topic        : %s\n", topic);
    printf("[TELEMETRY]   Payload len  : %zu bytes (limit=%u)\n",
           payload_len, MQTT_MAX_PAYLOAD_BYTES);
    printf("[TELEMETRY]   Payload      : %s\n", payload);
    printf("[TELEMETRY]   Channel      : TLS 1.3 / MQTT over port 8883\n");

    return 0;
}

void telemetry_cleanup(void)
{
    if (g_ssl_ctx) {
        SSL_CTX_free(g_ssl_ctx);
        g_ssl_ctx = NULL;
        printf("[TELEMETRY] TLS context freed\n");
    }
}
