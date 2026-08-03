/**
 * input_validation.h — Secure input parsing for camera command channel
 *
 * All data arriving from the companion app / cloud is treated as untrusted.
 * Validation enforces:
 *   - Command allowlisting (deny-by-default)
 *   - Hard size limits on messages and individual parameters
 *   - Rejection of non-printable / control characters
 *   - Device-ID format enforcement (alphanumeric + hyphen only)
 *
 * Standards references:
 *   - ETSI EN 303 645 clause 5.6.1  (Minimize attack surface / input validation)
 *   - IEC 62443-4-2 SR 3.5          (Input validation)
 *   - CRA Essential Req. 1(b)        (No exploitable vulnerabilities at delivery)
 *   - OWASP IoT Attack Surface Area  (Firmware / Application layer input validation)
 */

#ifndef INPUT_VALIDATION_H
#define INPUT_VALIDATION_H

#include <stdint.h>
#include <stddef.h>

/* Hard limits */
#define CMD_MAX_LEN         64U
#define PARAM_MAX_LEN       128U
#define MAX_CMD_PARAMS      8U
#define DEVICE_ID_MAX_LEN   31U   /* +1 for NUL */
#define FW_VER_STR_MAX_LEN  16U

/* Maximum total message length (one CMD + MAX_CMD_PARAMS colon-separated params) */
#define MSG_MAX_LEN  (CMD_MAX_LEN + MAX_CMD_PARAMS * (PARAM_MAX_LEN + 1U))

typedef enum {
    CMD_SYNC_START      = 0,
    CMD_SYNC_STOP       = 1,
    CMD_FW_UPDATE       = 2,
    CMD_STATUS_REQUEST  = 3,
    CMD_UNKNOWN         = -1,
} cam_command_type_t;

typedef struct {
    cam_command_type_t  type;
    char                params[MAX_CMD_PARAMS][PARAM_MAX_LEN + 1];
    uint8_t             param_count;
} parsed_command_t;

/**
 * Parse and validate a raw command message.
 * Format: "CMD[:param1[:param2[...]]]"   — colon-separated, no quoting.
 *
 * Validation steps (in order):
 *   1. NULL / length checks.
 *   2. Full message scan: reject any non-printable characters.
 *   3. Split on ':' and validate command token against allowlist.
 *   4. Validate each parameter's length.
 *
 * @param raw_msg  Pointer to incoming message bytes (need not be NUL-terminated).
 * @param msg_len  Length of raw_msg in bytes.
 * @param out      Output struct; zeroed on entry, populated on success.
 * @return 0 on success, -1 if the message fails any validation check.
 */
int validate_and_parse_command(const char *raw_msg, size_t msg_len,
                                parsed_command_t *out);

/**
 * Validate a device-ID string.
 * Accepts: [A-Za-z0-9-], length 1..DEVICE_ID_MAX_LEN.
 *
 * @param device_id  NUL-terminated string.
 * @param len        strlen(device_id) — must be > 0.
 * @return 0 if valid, -1 if invalid.
 */
int validate_device_id(const char *device_id, size_t len);

/**
 * Validate a firmware version string.
 * Accepts: "MAJOR.MINOR.PATCH" where each component is a non-negative integer,
 * and MAJOR <= 99, MINOR <= 99, PATCH <= 9999.
 *
 * @param ver_str  NUL-terminated string.
 * @param len      strlen(ver_str).
 * @return 0 if valid, -1 if invalid.
 */
int validate_fw_version_string(const char *ver_str, size_t len);

#endif /* INPUT_VALIDATION_H */
