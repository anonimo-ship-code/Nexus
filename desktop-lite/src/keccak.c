/* SPDX-License-Identifier: CC0-1.0
 * Esponja Keccak-f[1600] (FIPS 202) para Nexus Desktop Lite. Echa desde
 * la especificacion para este proyecto; nada de codigo de terceros.
 *
 * El lane (x, y) es state[x + 5*y]; los bytes entran/salen de los
 * lanes en little-endian, como define FIPS 202. Todas las cargas i
 * guardados son byte a byte, asi el codigo no depende del endian ni de
 * la alineacion (target Pentium III incluido). */
#include "keccak.h"

#include "nexus_lite/crypto.h" /* nl_wipe */

static uint64_t rotl64(uint64_t x, unsigned n) {
    if (n == 0) return x;
    return (uint64_t)((x << n) | (x >> (64u - n)));
}

/* Desplazamientos de rotacion Rho r[x][y], aplanados como [x + 5*y]
 * (FIPS 202 Table 2, generados por r = (t+1)(t+2)/2 mod 64 siguiendo
 * la orbita pi). */
static const uint8_t k_rho[25] = {
    0, 1, 62, 28, 27,   /* y = 0 */
    36, 44, 6, 55, 20,  /* y = 1 */
    3, 10, 43, 25, 39,  /* y = 2 */
    41, 45, 15, 21, 8,  /* y = 3 */
    18, 2, 61, 56, 14   /* y = 4 */
};

/* Constantes de ronda Iota RC[0..23] (FIPS 202 Section 3.2.5). */
static const uint64_t k_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static void keccak_f1600(uint64_t state[25]) {
    int round, x, y;
    for (round = 0; round < 24; round++) {
        uint64_t c[5], d[5], b[25];
        /* Theta: paridades de columna, i luego se mezclan las columnas vecinas. */
        for (x = 0; x < 5; x++)
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^
                   state[x + 20];
        for (x = 0; x < 5; x++)
            d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
        for (y = 0; y < 5; y++)
            for (x = 0; x < 5; x++) state[x + 5 * y] ^= d[x];
        /* Rho + Pi: rota cada lane i mueve (x, y) a (y, 2x + 3y). */
        for (y = 0; y < 5; y++)
            for (x = 0; x < 5; x++)
                b[y + 5 * ((2 * x + 3 * y) % 5)] =
                    rotl64(state[x + 5 * y], k_rho[x + 5 * y]);
        /* Chi: el unico paso no lineal, por filas. */
        for (y = 0; y < 5; y++)
            for (x = 0; x < 5; x++)
                state[x + 5 * y] =
                    b[x + 5 * y] ^
                    ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y]);
        /* Iota. */
        state[0] ^= k_rc[round];
    }
}

void nl_keccak_init(nl_keccak_ctx *ctx, size_t rate, uint8_t suffix) {
    int i;
    for (i = 0; i < 25; i++) ctx->state[i] = 0;
    ctx->rate = rate;
    ctx->pos = 0;
    ctx->suffix = suffix;
    ctx->squeezing = 0;
}

void nl_sha3_256_init(nl_keccak_ctx *ctx) { nl_keccak_init(ctx, 136, 0x06); }
void nl_sha3_512_init(nl_keccak_ctx *ctx) { nl_keccak_init(ctx, 72, 0x06); }
void nl_shake128_init(nl_keccak_ctx *ctx) { nl_keccak_init(ctx, 168, 0x1f); }
void nl_shake256_init(nl_keccak_ctx *ctx) { nl_keccak_init(ctx, 136, 0x1f); }

void nl_keccak_absorb(nl_keccak_ctx *ctx, const uint8_t *data, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        if (ctx->pos == ctx->rate) {
            keccak_f1600(ctx->state);
            ctx->pos = 0;
        }
        ctx->state[ctx->pos / 8] ^=
            (uint64_t)data[i] << (8u * (unsigned)(ctx->pos % 8));
        ctx->pos++;
    }
}

void nl_keccak_squeeze(nl_keccak_ctx *ctx, uint8_t *out, size_t len) {
    size_t i;
    if (!ctx->squeezing) {
        if (ctx->pos == ctx->rate) {
            keccak_f1600(ctx->state);
            ctx->pos = 0;
        }
        /* Sufijo delimitado, i luego el 1 final de pad10*1 en el ultimo
         * byte del rate (los dos pueden caer en el mismo byte; el XOR ya
         * se encarga). */
        ctx->state[ctx->pos / 8] ^=
            (uint64_t)ctx->suffix << (8u * (unsigned)(ctx->pos % 8));
        ctx->state[(ctx->rate - 1) / 8] ^=
            (uint64_t)0x80u << (8u * (unsigned)((ctx->rate - 1) % 8));
        keccak_f1600(ctx->state);
        ctx->pos = 0;
        ctx->squeezing = 1;
    }
    for (i = 0; i < len; i++) {
        if (ctx->pos == ctx->rate) {
            keccak_f1600(ctx->state);
            ctx->pos = 0;
        }
        out[i] = (uint8_t)(ctx->state[ctx->pos / 8] >>
                           (8u * (unsigned)(ctx->pos % 8)));
        ctx->pos++;
    }
}

static void oneshot(nl_keccak_ctx *ctx, uint8_t *out, size_t out_len,
                    const uint8_t *data, size_t len) {
    if (len > 0) nl_keccak_absorb(ctx, data, len);
    nl_keccak_squeeze(ctx, out, out_len);
    nl_wipe(ctx, sizeof(*ctx));
}

void nl_sha3_256(uint8_t out[32], const uint8_t *data, size_t len) {
    nl_keccak_ctx ctx;
    nl_sha3_256_init(&ctx);
    oneshot(&ctx, out, 32, data, len);
}

void nl_sha3_512(uint8_t out[64], const uint8_t *data, size_t len) {
    nl_keccak_ctx ctx;
    nl_sha3_512_init(&ctx);
    oneshot(&ctx, out, 64, data, len);
}

void nl_shake128(uint8_t *out, size_t out_len, const uint8_t *data,
                 size_t len) {
    nl_keccak_ctx ctx;
    nl_shake128_init(&ctx);
    oneshot(&ctx, out, out_len, data, len);
}

void nl_shake256(uint8_t *out, size_t out_len, const uint8_t *data,
                 size_t len) {
    nl_keccak_ctx ctx;
    nl_shake256_init(&ctx);
    oneshot(&ctx, out, out_len, data, len);
}
