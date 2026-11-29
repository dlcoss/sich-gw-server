#ifndef SICH_ED25519_H
#define SICH_ED25519_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SICH_ED25519_PUBKEY_LEN 32U
#define SICH_ED25519_SIG_LEN    64U
#define SICH_SHA512_LEN         64U

/*
 * Computes SHA-512 over data[0..len).
 */
void sich_sha512(const uint8_t* data, size_t len, uint8_t out_hash[SICH_SHA512_LEN]);

/*
 * Verifies a 64-byte Ed25519 signature against message and 32-byte public key.
 * Returns 1 if valid, 0 if invalid.
 */
int sich_ed25519_verify(const uint8_t sig[SICH_ED25519_SIG_LEN],
                        const uint8_t* msg,
                        size_t msg_len,
                        const uint8_t pk[SICH_ED25519_PUBKEY_LEN]);

/*
 * Constant-time byte comparison. Returns 1 if equal, 0 otherwise.
 */
int sich_ct_memeq(const uint8_t* a, const uint8_t* b, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* SICH_ED25519_H */
