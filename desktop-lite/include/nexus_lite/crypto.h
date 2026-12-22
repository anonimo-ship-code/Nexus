/* SPDX-License-Identifier: CC0-1.0
 * Nucleo de cripto de Nexus Desktop Lite. Esta echo desde las
 * especificaciones publicas (FIPS 180-4, RFC 5869, RFC 7748, RFC 8032,
 * tamaños de FIPS 203 i los parametros de la llamada en KalynaGcm.kt)
 * para este proyecto; nada de codigo de terceros.
 *
 * Reglas de diseño para todas las funciones de esta cabecera:
 *  - Sin asignacion dinamica, sin estado global que se pueda cambiar i
 *    sin RNG. La aleatoriedad (seeds / escalares / coins / nonces) la
 *    pone el que llama, sacada del CSPRNG de la plataforma.
 *  - Solo buffers de tamaño fijo; las longitudes se compruevan antes de
 *    escribir nada.
 *  - Si ay herror, los buffers de salida que ya se havian validado se
 *    ponen a cero donde se sabe su tamaño, asi el que llama i pasa del
 *    estado se lleva ceros, nunca un exito falso que parezca de verdad.
 *  - Los intermedios secretos se borran con nl_wipe() antes de volver.
 *
 * ESTADO: todas las primitivas estan echas. SHA-512/HKDF/X25519/Ed25519
 * contra sus vectores RFC/FIPS; ML-KEM-1024 contra los vectores NIST
 * ACVP FIPS203 (80/80 casos de ML-KEM-1024); Kalyna-512/KGCM contra los
 * vectores DSTU7624Test publicados de Bouncy Castle (bloque + KGCM-512).
 * Todavia falta un golden vector de comprobacion cruzada generado desde
 * la compilacion de Android/Kotlin (ver docs/golden-vectors.md).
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
    NL_ERR_INVALID = -1,         /* puntero NULL, longitud mala, codificacion mala */
    NL_ERR_NOT_IMPLEMENTED = -2, /* reservado; ahora ninguna funcion lo debuelve */
    NL_ERR_AUTH = -3,            /* la verificacion de firma / tag a fallado */
    NL_ERR_SMALL_ORDER = -4      /* resultado X25519 todo ceros (small-order) */
} nl_status;

/* ---- utilidades ------------------------------------------------------ */

/* Poner a cero de forma ke el compilador no lo quite (volatile). */
void nl_wipe(void *ptr, size_t len);

/* Igualdad en tiempo constante: debuelve 1 si son iguales i 0 si no. len puede ser 0. */
int nl_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

/* ---- SHA-512 (FIPS 180-4) -------------------------------------------- */

#define NL_SHA512_BYTES 64
#define NL_SHA512_BLOCK_BYTES 128

typedef struct {
    uint64_t state[8];
    uint64_t total_bytes; /* bytes del mensaje metidos asta ahora (antes del padding) */
    uint8_t block[NL_SHA512_BLOCK_BYTES];
    size_t block_len;
} nl_sha512_ctx;

void nl_sha512_init(nl_sha512_ctx *ctx);
void nl_sha512_update(nl_sha512_ctx *ctx, const uint8_t *data, size_t len);
void nl_sha512_final(nl_sha512_ctx *ctx, uint8_t out[NL_SHA512_BYTES]);

/* De una sola vez. data solo puede ser NULL cuando len == 0. */
nl_status nl_sha512(uint8_t out[NL_SHA512_BYTES], const uint8_t *data, size_t len);

/* ---- HMAC-SHA512 / HKDF-SHA512 (RFC 2104 / RFC 5869) ------------------ */

/* key puede tener la longitud ke sea (si es > tamaño de bloque se hashea primero, segun RFC 2104). */
nl_status nl_hmac_sha512(uint8_t out[NL_SHA512_BYTES],
                         const uint8_t *key, size_t key_len,
                         const uint8_t *data, size_t data_len);

/* HKDF extract+expand con SHA-512, igual ke Hkdf.kt:
 *  - salt NULL o salt_len == 0 significa HashLen bytes a cero (RFC 5869
 *    i Bouncy Castle HKDFParameters con salt nulo hacen lo mismo).
 *  - info solo puede ser NULL cuando info_len == 0.
 *  - out_len tiene ke estar en 1..255*64.
 */
#define NL_HKDF_SHA512_MAX_BYTES (255 * NL_SHA512_BYTES)
nl_status nl_hkdf_sha512(uint8_t *out, size_t out_len,
                         const uint8_t *ikm, size_t ikm_len,
                         const uint8_t *salt, size_t salt_len,
                         const uint8_t *info, size_t info_len);

/* ---- X25519 (RFC 7748) ------------------------------------------------ */

#define NL_X25519_BYTES 32

/* Multiplicacion por escalar. El escalar se le hace clamp por dentro
 * (RFC 7748), osea ke `scalar` son los 32 bytes aleatorios/privados en
 * crudo tal cual los guarda el ke llama. El bit de arriba de la
 * coordenada u se enmascara segun RFC 7748. Debuelve
 * NL_ERR_SMALL_ORDER (i pone `out` a cero) si el resultado es todo
 * ceros, ke es la comprobacion de RFC 7748 ke rechaza las claves
 * publicas small-order del otro lado. */
nl_status nl_x25519(uint8_t out[NL_X25519_BYTES],
                    const uint8_t scalar[NL_X25519_BYTES],
                    const uint8_t u[NL_X25519_BYTES]);

/* Sacar la clave publica: nl_x25519 con u = 9. */
nl_status nl_x25519_base(uint8_t out[NL_X25519_BYTES],
                         const uint8_t scalar[NL_X25519_BYTES]);

/* ---- Ed25519 (RFC 8032) ----------------------------------------------- */

#define NL_ED25519_SEED_BYTES 32
#define NL_ED25519_PUBLIC_BYTES 32
#define NL_ED25519_SIGNATURE_BYTES 64

/* Clave publica desde la seed de 32 bytes (el formato ke exporta Identity.kt). */
nl_status nl_ed25519_public_from_seed(uint8_t public_key[NL_ED25519_PUBLIC_BYTES],
                                      const uint8_t seed[NL_ED25519_SEED_BYTES]);

/* Firma determinista RFC 8032. msg solo puede ser NULL cuando msg_len == 0. */
nl_status nl_ed25519_sign(uint8_t signature[NL_ED25519_SIGNATURE_BYTES],
                          const uint8_t seed[NL_ED25519_SEED_BYTES],
                          const uint8_t *msg, size_t msg_len);

/* Verificacion estricta: rechaza codificaciones de punto no canonicas
 * (y >= p), x == 0 con el bit de signo puesto, S >= L, i A o R
 * small-order. Debuelve NL_OK, NL_ERR_AUTH, o NL_ERR_INVALID si ay
 * argumentos NULL. msg solo puede ser NULL cuando msg_len == 0. */
nl_status nl_ed25519_verify(const uint8_t public_key[NL_ED25519_PUBLIC_BYTES],
                            const uint8_t *msg, size_t msg_len,
                            const uint8_t signature[NL_ED25519_SIGNATURE_BYTES]);

/* ---- ML-KEM-1024 (FIPS 203) ------------------------------------------- */
/* Los tamaños son los codificados de FIPS 203 / Bouncy Castle ke usa
 * MlKem1024.kt (ml_kem_1024): ek 1568, dk 3168, ct 1568, ss 32.
 * La forma determinista con "coins" es a proposito: es la interfaz
 * interna de FIPS 203 (KeyGen_internal(d||z), Encaps_internal(m)), ke
 * es lo ke mueven los tests de respuesta conocida, i asi el RNG se
 * queda fuera del nucleo. Encaps rechaza un ek con algun coeficiente
 * >= 3329; decaps rechaza un dk cuyo H(ek) guardado no coincide, i usa
 * rechazo implicito si el ciphertext esta manipulado. Los argumentos
 * NULL debuelven NL_ERR_INVALID. */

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

/* ---- Kalyna-512 + KGCM (DSTU 7624, compatible con Bouncy Castle) ------ */
/* Los parametros i el framing son esactamente KalynaGcm.kt sobre
 * Bouncy Castle DSTU7624Engine(512) + KGCMBlockCipher:
 *  - key 64 bytes, nonce 64 bytes, tag 512 bits (64 bytes), bloque 64.
 *  - La longitud del AAD tiene ke ser multiplo de 64 (canonizacion del
 *    protocolo).
 *  - El plaintext se enmarca antes de cifrar asi: longitud big-endian
 *    de 4 bytes || plaintext || padding de ceros asta multiplo de 64
 *    bytes.
 *  - Longitud del plaintext <= 16 MiB. Ciphertext = longitud enmarcada
 *    + tag de 64 bytes.
 *  - La clave es de un solo uso: el ke llama deriva una clave de
 *    mensaje nueva por cada paquete.
 * Al descifrar primero se autentica i luego se descifra; si el tag, el
 * AAD, el ciphertext o el nonce estan manipulados se debuelve
 * NL_ERR_AUTH con la salida puesta a cero. */

#define NL_KALYNA_KEY_BYTES 64
#define NL_KALYNA_NONCE_BYTES 64
#define NL_KALYNA_TAG_BYTES 64
#define NL_KALYNA_BLOCK_BYTES 64
#define NL_KALYNA_MAX_PLAINTEXT_BYTES (16u * 1024u * 1024u)

/* Longitud enmarcada para una longitud de plaintext, o 0 si se pasa del maximo. */
size_t nl_kalyna_framed_len(size_t plaintext_len);

/* out recibe ciphertext||tag; *out_len se pone a framed_len + tag.
 * Debuelve NL_ERR_INVALID si out_cap es demasiado pequeño (no se
 * escribe nada). */
nl_status nl_kalyna512_kgcm_encrypt(uint8_t *out, size_t out_cap, size_t *out_len,
                                    const uint8_t key[NL_KALYNA_KEY_BYTES],
                                    const uint8_t nonce[NL_KALYNA_NONCE_BYTES],
                                    const uint8_t *aad, size_t aad_len,
                                    const uint8_t *plaintext, size_t plaintext_len);

/* Lo contrario de lo de arriba; tambien valida el marco de dentro
 * (campo de longitud i padding de ceros), i debuelve NL_ERR_AUTH si no
 * es canonico. */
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
