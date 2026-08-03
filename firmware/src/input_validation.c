/**
 * input_validation.c — Secure input parsing for camera command channel
 *
 * Security design principles applied here:
 *   - Deny-by-default: only commands on the explicit allowlist are accepted.
 *   - Fail-closed: any parsing error returns -1 immediately.
 *   - No dynamic memory: all operations use stack buffers with fixed sizes.
 *   - No shell invocation: strtok on a local copy, no system() / popen().
 *   - Two-layer validation: transport layer (this file) + application layer
 *     (domain-specific validators like validate_device_id).
 */

#include "input_validation.h"

#include <stdio.h>
#include <string.h>
#include <ctype.h>

/* -------------------------------------------------------------------------
 * Internal data
 * ---------------------------------------------------------------------- */

/* Allowlist of accepted command tokens — every other string is rejected */
static const struct {
    const char         *token;
    cam_command_type_t  type;
} COMMAND_ALLOWLIST[] = {
    { "SYNC_START",      CMD_SYNC_START     },
    { "SYNC_STOP",       CMD_SYNC_STOP      },
    { "FW_UPDATE",       CMD_FW_UPDATE      },
    { "STATUS_REQUEST",  CMD_STATUS_REQUEST },
    { NULL,              CMD_UNKNOWN        }  /* sentinel */
};

/* -------------------------------------------------------------------------
 * Internal helpers
 * ---------------------------------------------------------------------- */

static cam_command_type_t lookup_command(const char *token)
{
    for (int i = 0; COMMAND_ALLOWLIST[i].token != NULL; i++) {
        if (strcmp(token, COMMAND_ALLOWLIST[i].token) == 0) {
            return COMMAND_ALLOWLIST[i].type;
        }
    }
    return CMD_UNKNOWN;
}

/* -------------------------------------------------------------------------
 * Public API
 * ---------------------------------------------------------------------- */

int validate_and_parse_command(const char *raw_msg, size_t msg_len,
                                parsed_command_t *out)
{
    /* --- 1. Null / size guards --- */
    if (!raw_msg || !out) {
        fprintf(stderr, "[VALIDATION] NULL parameter\n");
        return -1;
    }
    if (msg_len == 0) {
        fprintf(stderr, "[VALIDATION] Empty message\n");
        return -1;
    }
    if (msg_len > MSG_MAX_LEN) {
        fprintf(stderr, "[VALIDATION] Message too long: %zu > %zu bytes\n",
                msg_len, (size_t)MSG_MAX_LEN);
        return -1;
    }

    /* --- 2. Full scan: reject control characters and non-printable bytes ---
     *
     * This catches: null bytes embedded mid-message (NUL injection),
     * ANSI escape codes, binary injection, and any byte that could confuse
     * downstream parsers. Only ASCII printable (0x20-0x7E) is accepted.
     */
    for (size_t i = 0; i < msg_len; i++) {
        unsigned char c = (unsigned char)raw_msg[i];
        if (!isprint(c)) {
            fprintf(stderr, "[VALIDATION] Non-printable byte at offset %zu: 0x%02X\n",
                    i, c);
            return -1;
        }
    }

    /* --- 3. Work on a NUL-terminated local copy (strtok modifies in-place) --- */
    char buf[MSG_MAX_LEN + 1];
    memcpy(buf, raw_msg, msg_len);
    buf[msg_len] = '\0';

    memset(out, 0, sizeof(*out));
    out->type = CMD_UNKNOWN;

    /* --- 4. Extract and validate the command token --- */
    char *saveptr = NULL;
    char *token = strtok_r(buf, ":", &saveptr);
    if (!token) {
        fprintf(stderr, "[VALIDATION] Failed to extract command token\n");
        return -1;
    }

    /* Check command length before lookup (strtok_r always NUL-terminates) */
    if (strlen(token) > CMD_MAX_LEN) {
        fprintf(stderr, "[VALIDATION] Command token too long\n");
        return -1;
    }

    out->type = lookup_command(token);
    if (out->type == CMD_UNKNOWN) {
        fprintf(stderr, "[VALIDATION] Unknown command: '%s' (not in allowlist)\n", token);
        return -1;
    }

    /* --- 5. Extract and bounds-check each parameter --- */
    while ((token = strtok_r(NULL, ":", &saveptr)) != NULL) {
        if (out->param_count >= MAX_CMD_PARAMS) {
            fprintf(stderr, "[VALIDATION] Too many parameters (max %u)\n",
                    MAX_CMD_PARAMS);
            return -1;
        }

        size_t plen = strlen(token);
        if (plen > PARAM_MAX_LEN) {
            fprintf(stderr, "[VALIDATION] Parameter %u too long: %zu > %zu\n",
                    out->param_count, plen, (size_t)PARAM_MAX_LEN);
            return -1;
        }

        /* Safe copy: dst is [PARAM_MAX_LEN + 1], plen <= PARAM_MAX_LEN */
        memcpy(out->params[out->param_count], token, plen + 1);
        out->param_count++;
    }

    return 0;
}

int validate_device_id(const char *device_id, size_t len)
{
    if (!device_id || len == 0 || len > DEVICE_ID_MAX_LEN) {
        fprintf(stderr, "[VALIDATION] device_id: invalid length %zu "
                "(max %u)\n", len, DEVICE_ID_MAX_LEN);
        return -1;
    }

    /*
     * Allowlist: [A-Za-z0-9-] only.
     * Rejects: path traversal sequences (../), null bytes, spaces,
     * shell metacharacters, and Unicode.
     */
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)device_id[i];
        if (!isalnum(c) && c != '-') {
            fprintf(stderr, "[VALIDATION] device_id: invalid char at pos %zu: "
                    "0x%02X\n", i, c);
            return -1;
        }
    }

    return 0;
}

int validate_fw_version_string(const char *ver_str, size_t len)
{
    if (!ver_str || len == 0 || len > FW_VER_STR_MAX_LEN) {
        fprintf(stderr, "[VALIDATION] fw_version: invalid length\n");
        return -1;
    }

    unsigned int major = 0, minor = 0, patch = 0;
    int parsed = sscanf(ver_str, "%u.%u.%u", &major, &minor, &patch);
    if (parsed != 3) {
        fprintf(stderr, "[VALIDATION] fw_version: bad format '%s' "
                "(expected MAJOR.MINOR.PATCH)\n", ver_str);
        return -1;
    }

    /*
     * Enforce reasonable value ranges.
     * PATCH allows up to 9999 for hotfix numbering.
     */
    if (major > 99 || minor > 99 || patch > 9999) {
        fprintf(stderr, "[VALIDATION] fw_version: component out of range "
                "(%u.%u.%u)\n", major, minor, patch);
        return -1;
    }

    /*
     * Additional check: verify the string doesn't contain extra characters
     * after the third component (e.g. "1.2.3extra" would pass sscanf
     * but should be rejected).
     */
    char reconstructed[FW_VER_STR_MAX_LEN + 1];
    int rc = snprintf(reconstructed, sizeof(reconstructed),
                      "%u.%u.%u", major, minor, patch);
    if (rc < 0 || (size_t)rc >= sizeof(reconstructed)) return -1;
    if (strcmp(reconstructed, ver_str) != 0) {
        fprintf(stderr, "[VALIDATION] fw_version: trailing garbage in '%s'\n",
                ver_str);
        return -1;
    }

    return 0;
}
