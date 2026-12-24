/* SPDX-License-Identifier: CC0-1.0
 * Nexus Desktop Lite crypto core. Written from the public specifications
 * (FIPS 180-4, RFC 5869, RFC 7748, RFC 8032, FIPS 203 sizes, and the
 * KalynaGcm.kt call-site parameters) for this project; no third-party code.
 *
 * Design rules for every function in this header:
 *  - No dynamic allocation, no global mutable state, no RNG. Callers supply
 *    randomness (seeds / scalars / coins / nonces) from the platform CSPRNG.
 *  - Fixed-size buffers only; lengths are validated before any write.
 *  - On error, output buffers that were validated are zeroed where their
 *    size is known, so a caller that ignores the status gets zeros, never
 *    a plausible-looking false success.
 *  - Secret intermediates are wiped with nl_wipe() before return.
 *
 * STATUS: all primitives are implemented. SHA-512/HKDF/X25519/Ed25519
 * against their RFC/FIPS vectors; ML-KEM-1024 against the NIST ACVP
 * FIPS203 vectors (80/80 ML-KEM-1024 cases); Kalyna-512/KGCM against
 * Bouncy Castle's published DSTU7624Test vectors (block + KGCM-512).
 * A cross-check golden vector generated from the Android/Kotlin build
 * is still pending (see docs/golden-vectors.md).
 */
#ifndef NEXUS_LITE_CRYPTO_H
#define NEXUS_LITE_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    NL_OK = 0,
    NL_ERR_INVALID = -1,         /* NULL pointer, bad length, bad encoding */
    NL_ERR_NOT_IMPLEMENTED = -2, /* reserved; no current function returns it */
    NL_ERR_AUTH = -3,            /* signature / tag verification failed */
    NL_ERR_SMALL_ORDER = -4      /* X25519 all-zero (small-order) result */
} nl_status;

/* ---- utilities ------------------------------------------------------- */

/* Compiler-resistant zeroing (volatile stores). */
void nl_wipe(void *ptr, size_t len);

/* Constant-time equality: returns 1 if equal, 0 otherwise. len may be 0. */
int nl_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

/* ---- SHA-512 (FIPS 180-4) -------------------------------------------- */

#define NL_SHA512_BYTES 64
#define NL_SHA512_BLOCK_BYTES 128

typedef struct {
    uint64_t state[8];
    uint64_t total_bytes; /* message bytes fed so far (before padding) */
    uint8_t block[NL_SHA512_BLOCK_BYTES];
    size_t block_len;
} nl_sha512_ctx;

void nl_sha512_init(nl_sha512_ctx *ctx);
void nl_sha512_update(nl_sha512_ctx *ctx, const uint8_t *data, size_t len);
void nl_sha512_final(nl_sha512_ctx *ctx, uint8_t out[NL_SHA512_BYTES]);

/* One-shot. data may be NULL only when len == 0. */
nl_status nl_sha512(uint8_t out[NL_SHA512_BYTES], const uint8_t *data, size_t len);

/* ---- HMAC-SHA512 / HKDF-SHA512 (RFC 2104 / RFC 5869) ------------------ */

/* key may be any length (hashed first if > block size, per RFC 2104). */
nl_status nl_hmac_sha512(uint8_t out[NL_SHA512_BYTES],
                         const uint8_t *key, size_t key_len,
                         const uint8_t *data, size_t data_len);

/* HKDF extract+expand with SHA-512, matching Hkdf.kt:
 *  - salt NULL or salt_len == 0 means HashLen zero bytes (RFC 5869 and
 *    Bouncy Castle HKDFParameters with a null salt behave the same).
 *  - info may be NULL only when info_len == 0.
 *  - out_len must be in 1..255*64.
 */
#define NL_HKDF_SHA512_MAX_BYTES (255 * NL_SHA512_BYTES)
nl_status nl_hkdf_sha512(uint8_t *out, size_t out_len,
                         const uint8_t *ikm, size_t ikm_len,
                         const uint8_t *salt, size_t salt_len,
                         const uint8_t *info, size_t info_len);

/* ---- X25519 (RFC 7748) ------------------------------------------------ */

#define NL_X25519_BYTES 32

/* Scalar multiplication. The scalar is clamped internally (RFC 7748), so
 * `scalar` is the raw 32 random/private bytes as stored by the caller.
 * The u-coordinate's top bit is masked per RFC 7748. Returns
 * NL_ERR_SMALL_ORDER (and zeroes `out`) if the result is all zero, which
 * is the RFC 7748 check that rejects small-order peer public keys. */
nl_status nl_x25519(uint8_t out[NL_X25519_BYTES],
                    const uint8_t scalar[NL_X25519_BYTES],
                    const uint8_t u[NL_X25519_BYTES]);

/* Public key derivation: nl_x25519 with u = 9. */
nl_status nl_x25519_base(uint8_t out[NL_X25519_BYTES],
                         const uint8_t scalar[NL_X25519_BYTES]);

/* ---- Ed25519 (RFC 8032) ----------------------------------------------- */

#define NL_ED25519_SEED_BYTES 32
#define NL_ED25519_PUBLIC_BYTES 32
#define NL_ED25519_SIGNATURE_BYTES 64

/* Public key from the 32-byte seed (the format Identity.kt exports). */
nl_status nl_ed25519_public_from_seed(uint8_t public_key[NL_ED25519_PUBLIC_BYTES],
                                      const uint8_t seed[NL_ED25519_SEED_BYTES]);

/* Deterministic RFC 8032 signing. msg may be NULL only when msg_len == 0. */
nl_status nl_ed25519_sign(uint8_t signature[NL_ED25519_SIGNATURE_BYTES],
                          const uint8_t seed[NL_ED25519_SEED_BYTES],
                          const uint8_t *msg, size_t msg_len);

/* Strict verification: rejects non-canonical point encodings (y >= p),
 * x == 0 with the sign bit set, S >= L, and small-order A or R.
 * Returns NL_OK, NL_ERR_AUTH, or NL_ERR_INVALID for NULL arguments.
 * msg may be NULL only when msg_len == 0. */
nl_status nl_ed25519_verify(const uint8_t public_key[NL_ED25519_PUBLIC_BYTES],
                            const uint8_t *msg, size_t msg_len,
                            const uint8_t signature[NL_ED25519_SIGNATURE_BYTES]);

/* ---- ML-KEM-1024 (FIPS 203) ------------------------------------------- */
/* Sizes are the FIPS 203 / Bouncy Castle encoded sizes used by
 * MlKem1024.kt (ml_kem_1024): ek 1568, dk 3168, ct 1568, ss 32.
 * The deterministic "coins" form is deliberate: it is the FIPS 203
 * internal interface (KeyGen_internal(d||z), Encaps_internal(m)), which
 * is what known-answer tests drive, and it keeps RNG out of the core.
 * Encaps rejects an ek with any coefficient >= 3329; decaps rejects a
 * dk whose stored H(ek) does not match, and uses implicit rejection
 * for a tampered ciphertext. NULL arguments return NL_ERR_INVALID. */

#define NL_MLKEM1024_PUBLIC_BYTES 1568
#define NL_MLKEM1024_PRIVATE_BYTES 3168
#define NL_MLKEM1024_CIPHERTEXT_BYTES 1568
#define NL_MLKEM1024_SHARED_SECRET_BYTES 32
#define NL_MLKEM1024_KEYGEN_COINS_BYTES 64 /* d (32) || z (32) */
#define NL_MLKEM1024_ENCAPS_COINS_BYTES 32 /* m */

nl_status nl_mlkem1024_keypair_from_coins(
    uint8_t public_key[NL_MLKEM1024_PUBLIC_BYTES],
    uint8_t private_key[NL_MLKEM1024_PRIVATE_BYTES],
    const uint8_t coins[NL_MLKEM1024_KEYGEN_COINS_BYTES]);

nl_status nl_mlkem1024_encaps_with_coins(
    uint8_t ciphertext[NL_MLKEM1024_CIPHERTEXT_BYTES],
    uint8_t shared_secret[NL_MLKEM1024_SHARED_SECRET_BYTES],
    const uint8_t public_key[NL_MLKEM1024_PUBLIC_BYTES],
    const uint8_t coins[NL_MLKEM1024_ENCAPS_COINS_BYTES]);

nl_status nl_mlkem1024_decaps(
    uint8_t shared_secret[NL_MLKEM1024_SHARED_SECRET_BYTES],
    const uint8_t private_key[NL_MLKEM1024_PRIVATE_BYTES],
    const uint8_t ciphertext[NL_MLKEM1024_CIPHERTEXT_BYTES]);

/* ---- Kalyna-512 + KGCM (DSTU 7624, Bouncy Castle compatible) ----------- */
/* Parameters and framing are exactly KalynaGcm.kt over Bouncy Castle
 * DSTU7624Engine(512) + KGCMBlockCipher:
 *  - key 64 bytes, nonce 64 bytes, tag 512 bits (64 bytes), block 64.
 *  - AAD length must be a multiple of 64 (protocol canonicalisation).
 *  - Plaintext is framed before encryption as: 4-byte big-endian length
 *    || plaintext || zero padding up to a multiple of 64 bytes.
 *  - Plaintext length <= 16 MiB. Ciphertext = framed length + 64-byte tag.
 *  - The key is single-use: callers derive a fresh message key per packet.
 * Decryption authenticates before decrypting; a tampered tag, AAD,
 * ciphertext or nonce returns NL_ERR_AUTH with the output zeroed. */

#define NL_KALYNA_KEY_BYTES 64
#define NL_KALYNA_NONCE_BYTES 64
#define NL_KALYNA_TAG_BYTES 64
#define NL_KALYNA_BLOCK_BYTES 64
#define NL_KALYNA_MAX_PLAINTEXT_BYTES (16u * 1024u * 1024u)

/* Framed length for a plaintext length, or 0 if it exceeds the maximum. */
size_t nl_kalyna_framed_len(size_t plaintext_len);

/* out receives ciphertext||tag; *out_len is set to framed_len + tag.
 * Returns NL_ERR_INVALID if out_cap is too small (nothing written). */
nl_status nl_kalyna512_kgcm_encrypt(uint8_t *out, size_t out_cap, size_t *out_len,
                                    const uint8_t key[NL_KALYNA_KEY_BYTES],
                                    const uint8_t nonce[NL_KALYNA_NONCE_BYTES],
                                    const uint8_t *aad, size_t aad_len,
                                    const uint8_t *plaintext, size_t plaintext_len);

/* lo mismo pero reyenando asta un bucket fijo, pa k el tamaño del
 * paquete no chibe lo k mide el texto (Android usa buckets, p.ej.
 * 512): framed = bucket_bytes si es multiplo de 64 i cabe el plano
 * con su prefijo de longitud, si no NL_ERR_INVALID i no se escribe
 * nada. el reyeno tras el plano ba todo a ceros, como siempre */
nl_status nl_kalyna512_kgcm_encrypt_bucket(uint8_t *out, size_t out_cap, size_t *out_len,
                                           const uint8_t key[NL_KALYNA_KEY_BYTES],
                                           const uint8_t nonce[NL_KALYNA_NONCE_BYTES],
                                           const uint8_t *aad, size_t aad_len,
                                           const uint8_t *plaintext, size_t plaintext_len,
                                           size_t bucket_bytes);

/* Inverse of the above; also validates the inner frame (length field
 * and zero padding), returning NL_ERR_AUTH if it is not canonical.
 * ojo: el framed puede ser mas grande k el minimo del plano (bucket
 * de Android, cualkier multiplo de 64) siempre k todo el reyeno tras
 * el plano sean ceros, k es lo k acepta Kotlin; antes esto exigia el
 * framed justo i rechazaba los paquetes con bucket 512. out_cap
 * sigue teniendo k dar pa framed - 4, como asta ahora */
nl_status nl_kalyna512_kgcm_decrypt(uint8_t *out, size_t out_cap, size_t *out_len,
                                    const uint8_t key[NL_KALYNA_KEY_BYTES],
                                    const uint8_t nonce[NL_KALYNA_NONCE_BYTES],
                                    const uint8_t *aad, size_t aad_len,
                                    const uint8_t *ciphertext_and_tag,
                                    size_t ciphertext_and_tag_len);

#ifdef __cplusplus
}
#endif

#endif /* NEXUS_LITE_CRYPTO_H */
