/**
 * secure_boot.c — Ed25519 firmware signature verification
 *
 * Uses libsodium's crypto_sign_* (Ed25519) for all cryptographic operations.
 * Ed25519 is preferred over RSA/ECDSA for this use-case because:
 *   - Constant-time implementation (no timing side-channel)
 *   - Deterministic signatures (no need for a TRNG during signing)
 *   - Small key and signature sizes (fits constrained boot ROM)
 *   - Resistant to fault injection on the comparison (crypto_sign_verify_detached
 *     uses a constant-time memcmp internally)
 */

#include "secure_boot.h"

#include <stdio.h>
#include <string.h>
#include <sodium.h>

/* -------------------------------------------------------------------------
 * Public API
 * ---------------------------------------------------------------------- */

int secure_boot_generate_keypair(uint8_t *pk_out, uint8_t *sk_out)
{
    if (!pk_out || !sk_out) {
        fprintf(stderr, "[SECURE_BOOT] generate_keypair: NULL parameter\n");
        return -1;
    }
    /* crypto_sign_keypair fills pk (32 bytes) and sk (64 bytes) */
    return crypto_sign_keypair(pk_out, sk_out);
}

int secure_boot_sign_firmware(const uint8_t *fw_data, size_t fw_len,
                               const uint8_t *sk, uint8_t *sig_out)
{
    if (!fw_data || !sk || !sig_out) {
        fprintf(stderr, "[SECURE_BOOT] sign: NULL parameter\n");
        return -1;
    }
    if (fw_len == 0 || fw_len > FW_MAX_SIZE) {
        fprintf(stderr, "[SECURE_BOOT] sign: invalid fw_len=%zu\n", fw_len);
        return -1;
    }

    unsigned long long sig_len = 0;
    int rc = crypto_sign_detached(sig_out, &sig_len, fw_data, fw_len, sk);
    if (rc != 0) {
        fprintf(stderr, "[SECURE_BOOT] sign: crypto_sign_detached failed\n");
        return -1;
    }

    /* Sanity: libsodium always produces exactly SECURE_BOOT_SIG_BYTES */
    if (sig_len != SECURE_BOOT_SIG_BYTES) {
        fprintf(stderr, "[SECURE_BOOT] sign: unexpected sig length %llu\n", sig_len);
        return -1;
    }

    return 0;
}

secure_boot_result_t secure_boot_verify(const uint8_t *fw_data, size_t fw_len,
                                         const uint8_t *signature,
                                         const uint8_t *public_key)
{
    /* --- Input validation --- */
    if (!fw_data || !signature || !public_key) {
        fprintf(stderr, "[SECURE_BOOT] verify: NULL parameter\n");
        return SECURE_BOOT_ERR_NULL_PARAM;
    }
    if (fw_len == 0) {
        fprintf(stderr, "[SECURE_BOOT] verify: empty firmware\n");
        return SECURE_BOOT_ERR_FW_EMPTY;
    }
    if (fw_len > FW_MAX_SIZE) {
        fprintf(stderr, "[SECURE_BOOT] verify: fw_len=%zu exceeds FW_MAX_SIZE=%u\n",
                fw_len, FW_MAX_SIZE);
        return SECURE_BOOT_ERR_FW_TOO_LARGE;
    }

    /*
     * crypto_sign_verify_detached returns 0 on success, -1 on failure.
     * It uses a constant-time comparison internally — safe against
     * timing-based signature forgery.
     */
    if (crypto_sign_verify_detached(signature, fw_data, fw_len, public_key) != 0) {
        fprintf(stderr, "[SECURE_BOOT] verify: signature mismatch — rejecting firmware\n");
        return SECURE_BOOT_ERR_BAD_SIGNATURE;
    }

    return SECURE_BOOT_OK;
}

const char *secure_boot_result_str(secure_boot_result_t result)
{
    switch (result) {
        case SECURE_BOOT_OK:                 return "OK";
        case SECURE_BOOT_ERR_NULL_PARAM:     return "NULL_PARAM";
        case SECURE_BOOT_ERR_FW_TOO_LARGE:   return "FW_TOO_LARGE";
        case SECURE_BOOT_ERR_FW_EMPTY:       return "FW_EMPTY";
        case SECURE_BOOT_ERR_INVALID_PUBKEY: return "INVALID_PUBKEY";
        case SECURE_BOOT_ERR_BAD_SIGNATURE:  return "BAD_SIGNATURE";
        default:                             return "UNKNOWN";
    }
}
