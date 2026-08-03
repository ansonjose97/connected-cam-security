/**
 * secure_boot.h — Ed25519 firmware signature verification
 *
 * Implements the "Secure Boot" concept required by:
 *   - ETSI EN 303 645 clause 5.6  (Minimize exposed attack surfaces)
 *   - IEC 62443-4-2 SR 3.4        (Software and information integrity)
 *   - CRA Essential Req. 1(e)     (Secure-by-default / integrity of updates)
 *
 * Uses libsodium's Ed25519 (crypto_sign_*) — constant-time, no padding oracle.
 */

#ifndef SECURE_BOOT_H
#define SECURE_BOOT_H

#include <stdint.h>
#include <stddef.h>
#include <sodium.h>

/* Maximum accepted firmware image size: 1 MiB */
#define FW_MAX_SIZE (1024U * 1024U)

/* Public key size for Ed25519 (32 bytes) */
#define SECURE_BOOT_PK_BYTES  crypto_sign_PUBLICKEYBYTES

/* Detached signature size for Ed25519 (64 bytes) */
#define SECURE_BOOT_SIG_BYTES crypto_sign_BYTES

typedef enum {
    SECURE_BOOT_OK                 = 0,
    SECURE_BOOT_ERR_NULL_PARAM     = -1,
    SECURE_BOOT_ERR_FW_TOO_LARGE   = -2,
    SECURE_BOOT_ERR_FW_EMPTY       = -3,
    SECURE_BOOT_ERR_INVALID_PUBKEY = -4,
    SECURE_BOOT_ERR_BAD_SIGNATURE  = -5,
} secure_boot_result_t;

/**
 * Generate a fresh Ed25519 keypair.
 * In production the secret key is generated once, burned into a secure element,
 * and the public key is fused into OTP at manufacture.
 *
 * @param pk_out  Buffer of SECURE_BOOT_PK_BYTES for the public key.
 * @param sk_out  Buffer of crypto_sign_SECRETKEYBYTES for the secret key.
 * @return 0 on success, -1 on failure.
 */
int secure_boot_generate_keypair(uint8_t *pk_out, uint8_t *sk_out);

/**
 * Sign a firmware image with the device's secret key.
 * This runs offline (release engineering), not on the camera.
 *
 * @param fw_data  Pointer to firmware bytes.
 * @param fw_len   Length of firmware in bytes.
 * @param sk       Secret key (crypto_sign_SECRETKEYBYTES).
 * @param sig_out  Buffer of SECURE_BOOT_SIG_BYTES for the detached signature.
 * @return 0 on success, -1 on failure.
 */
int secure_boot_sign_firmware(const uint8_t *fw_data, size_t fw_len,
                               const uint8_t *sk, uint8_t *sig_out);

/**
 * Verify a firmware image signature. This is what the bootloader runs at power-on
 * BEFORE loading any firmware bytes into executable memory.
 *
 * @param fw_data    Pointer to firmware bytes.
 * @param fw_len     Length in bytes.
 * @param signature  Detached Ed25519 signature (SECURE_BOOT_SIG_BYTES).
 * @param public_key OTP-burned device public key (SECURE_BOOT_PK_BYTES).
 * @return SECURE_BOOT_OK on valid signature, error code otherwise.
 */
secure_boot_result_t secure_boot_verify(const uint8_t *fw_data, size_t fw_len,
                                         const uint8_t *signature,
                                         const uint8_t *public_key);

/** Human-readable description of a secure_boot_result_t code. */
const char *secure_boot_result_str(secure_boot_result_t result);

#endif /* SECURE_BOOT_H */
