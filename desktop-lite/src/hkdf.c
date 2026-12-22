/* SPDX-License-Identifier: CC0-1.0
 * HMAC-SHA512 (RFC 2104) i HKDF-SHA512 (RFC 5869) echos desde los RFC
 * para Nexus Desktop Lite; nada de codigo de terceros. Sin asignacion:
 * el bucle de expand va pasando T(i-1) || info || counter por el
 * contexto del hash. */
#include "nexus_lite/crypto.h"

#include <string.h>

/* HMAC sobre asta tres segmentos; cualkier segmento puede ser NULL
 * cuando su longitud es 0. La clave se trata segun RFC 2104 (las
 * claves largas se hashean primero). */
static void hmac_sha512_segments(uint8_t out[NL_SHA512_BYTES],
                                 const uint8_t *key, size_t key_len,
                                 const uint8_t *seg1, size_t seg1_len,
                                 const uint8_t *seg2, size_t seg2_len,
                                 const uint8_t *seg3, size_t seg3_len) {
    uint8_t key_block[NL_SHA512_BLOCK_BYTES];
    uint8_t pad[NL_SHA512_BLOCK_BYTES];
    uint8_t inner[NL_SHA512_BYTES];
    nl_sha512_ctx ctx;
    size_t i;

    memset(key_block, 0, sizeof(key_block));
    if (key_len > NL_SHA512_BLOCK_BYTES) {
        (void)nl_sha512(key_block, key, key_len); /* escribe 64, el resto se keda a 0 */
    } else if (key_len > 0) {
        memcpy(key_block, key, key_len);
    }

    for (i = 0; i < NL_SHA512_BLOCK_BYTES; i++) pad[i] = (uint8_t)(key_block[i] ^ 0x36);
    nl_sha512_init(&ctx);
    nl_sha512_update(&ctx, pad, sizeof(pad));
    if (seg1_len > 0) nl_sha512_update(&ctx, seg1, seg1_len);
    if (seg2_len > 0) nl_sha512_update(&ctx, seg2, seg2_len);
    if (seg3_len > 0) nl_sha512_update(&ctx, seg3, seg3_len);
    nl_sha512_final(&ctx, inner);

    for (i = 0; i < NL_SHA512_BLOCK_BYTES; i++) pad[i] = (uint8_t)(key_block[i] ^ 0x5c);
    nl_sha512_init(&ctx);
    nl_sha512_update(&ctx, pad, sizeof(pad));
    nl_sha512_update(&ctx, inner, sizeof(inner));
    nl_sha512_final(&ctx, out);

    nl_wipe(key_block, sizeof(key_block));
    nl_wipe(pad, sizeof(pad));
    nl_wipe(inner, sizeof(inner));
}

nl_status nl_hmac_sha512(uint8_t out[NL_SHA512_BYTES],
                         const uint8_t *key, size_t key_len,
                         const uint8_t *data, size_t data_len) {
    if (out == NULL || (key == NULL && key_len > 0) ||
        (data == NULL && data_len > 0))
        return NL_ERR_INVALID;
    hmac_sha512_segments(out, key, key_len, data, data_len, NULL, 0, NULL, 0);
    return NL_OK;
}

nl_status nl_hkdf_sha512(uint8_t *out, size_t out_len,
                         const uint8_t *ikm, size_t ikm_len,
                         const uint8_t *salt, size_t salt_len,
                         const uint8_t *info, size_t info_len) {
    uint8_t zero_salt[NL_SHA512_BYTES];
    uint8_t prk[NL_SHA512_BYTES];
    uint8_t t[NL_SHA512_BYTES];
    uint8_t t_next[NL_SHA512_BYTES];
    size_t done = 0;
    unsigned counter = 1;

    if (out == NULL || out_len == 0 || out_len > NL_HKDF_SHA512_MAX_BYTES ||
        (ikm == NULL && ikm_len > 0) ||
        (salt == NULL && salt_len > 0) ||
        (info == NULL && info_len > 0)) {
        if (out != NULL && out_len <= NL_HKDF_SHA512_MAX_BYTES) nl_wipe(out, out_len);
        return NL_ERR_INVALID;
    }

    /* Extract: PRK = HMAC(salt, IKM); si no ay salt = HashLen ceros, ke
     * es lo mismo ke hace RFC 5869 i lo ke hace Hkdf.kt cuando pasa un
     * salt nulo a Bouncy Castle si el salt del ke llama esta vacio. */
    if (salt_len == 0) {
        memset(zero_salt, 0, sizeof(zero_salt));
        salt = zero_salt;
        salt_len = sizeof(zero_salt);
    }
    hmac_sha512_segments(prk, salt, salt_len, ikm, ikm_len, NULL, 0, NULL, 0);

    /* Expand: T(i) = HMAC(PRK, T(i-1) || info || byte(i)), T(0) vacio. */
    memset(t, 0, sizeof(t));
    while (done < out_len) {
        uint8_t counter_byte = (uint8_t)counter;
        size_t take = out_len - done;
        if (take > NL_SHA512_BYTES) take = NL_SHA512_BYTES;
        hmac_sha512_segments(t_next, prk, sizeof(prk),
                             done > 0 ? t : NULL, done > 0 ? NL_SHA512_BYTES : 0,
                             info, info_len,
                             &counter_byte, 1);
        memcpy(t, t_next, sizeof(t));
        memcpy(out + done, t, take);
        done += take;
        counter++;
    }

    nl_wipe(zero_salt, sizeof(zero_salt));
    nl_wipe(prk, sizeof(prk));
    nl_wipe(t, sizeof(t));
    nl_wipe(t_next, sizeof(t_next));
    return NL_OK;
}
