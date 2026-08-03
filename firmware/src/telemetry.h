/**
 * telemetry.h — TLS-secured MQTT telemetry channel
 *
 * Provides a secure status/alert channel from the camera device to the
 * companion app / cloud backend, using:
 *   - TLS 1.3 only (no fallback to older versions)
 *   - Mutual TLS (mTLS) with device certificate
 *   - Strong cipher suites only
 *   - Bounded payload serialization
 *
 * Standards references:
 *   - ETSI EN 303 645 clause 5.5.4  (Secure communication: use TLS 1.2+ / strong ciphers)
 *   - IEC 62443-4-2 SR 4.3          (Use cryptography)
 *   - CRA Essential Req. 1(f)        (Secure communication protocols)
 */

#ifndef TELEMETRY_H
#define TELEMETRY_H

#include <stdint.h>
#include <stddef.h>

/* MQTT topics used by the camera device */
#define TELEMETRY_TOPIC_STATUS  "leica/cam/status"
#define TELEMETRY_TOPIC_ALERT   "leica/cam/alert"
#define TELEMETRY_TOPIC_BOOT    "leica/cam/boot"

/* Hard upper bound on any MQTT payload we will send */
#define MQTT_MAX_PAYLOAD_BYTES  512U

/* Device status telemetry payload */
typedef struct {
    char     device_id[32];        /* e.g. "LEICA-M11-0042" */
    uint8_t  battery_pct;          /* 0-100 */
    int8_t   wifi_rssi_dbm;        /* e.g. -65 */
    uint32_t firmware_version;     /* packed BCD: 0x01020003 = 1.2.0.3 */
    uint8_t  sync_active;          /* 1 = syncing to companion app */
    uint32_t uptime_seconds;
} cam_telemetry_t;

/* TLS + MQTT broker configuration */
typedef struct {
    const char *broker_host;        /* e.g. "mqtt.leica-cloud.example.com" */
    uint16_t    broker_port;        /* 8883 for TLS MQTT */
    const char *ca_cert_path;       /* Path to CA cert bundle for server verification */
    const char *client_cert_path;   /* mTLS: device certificate (PEM) */
    const char *client_key_path;    /* mTLS: device private key (PEM) */
} tls_mqtt_config_t;

/**
 * Initialise the TLS context (OpenSSL SSL_CTX).
 * Forces TLS 1.3, sets strong cipher suites, enables peer verification,
 * and loads client certificate/key for mTLS.
 *
 * @param cfg  TLS + broker configuration.
 * @return 0 on success, -1 on failure.
 */
int telemetry_init_tls_context(const tls_mqtt_config_t *cfg);

/**
 * Serialize a cam_telemetry_t into a bounded JSON string.
 * Uses snprintf to prevent buffer overflows; returns -1 if buf_len is too small.
 *
 * @param status   Source telemetry struct.
 * @param buf      Output buffer.
 * @param buf_len  Size of buf in bytes.
 * @return Number of bytes written (excluding NUL), or -1 on error.
 */
int telemetry_serialize_status(const cam_telemetry_t *status,
                                char *buf, size_t buf_len);

/**
 * Publish a payload over the TLS-secured channel.
 * In this simulation the channel is the configured SSL_CTX; actual socket
 * connection is mocked to keep the demo self-contained without a live broker.
 *
 * @param topic       MQTT topic string.
 * @param payload     Payload bytes.
 * @param payload_len Payload length (must be <= MQTT_MAX_PAYLOAD_BYTES).
 * @return 0 on success, -1 on error.
 */
int telemetry_publish(const char *topic, const char *payload, size_t payload_len);

/** Free resources held by the TLS context. */
void telemetry_cleanup(void);

#endif /* TELEMETRY_H */
