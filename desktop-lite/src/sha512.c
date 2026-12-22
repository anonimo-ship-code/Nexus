/* SPDX-License-Identifier: CC0-1.0
 * SHA-512 echo desde FIPS 180-4 para Nexus Desktop Lite; nada de
 * codigo de terceros. El IV son las partes fraccionarias de las raices
 * cuadradas de los 8 primeros primos i K las partes fraccionarias de
 * las raices cubicas de los 80 primeros primos, escaladas por 2^64,
 * esactamente como las define FIPS 180-4 (valores bueltos a sacar con
 * aritmetica entera esacta, no copiados de una tabla). */
#include "nexus_lite/crypto.h"

#include <string.h>

static const uint64_t NL_SHA512_K[80] = {
    0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
    0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
    0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
    0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
};

static uint64_t rotr64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64u - n));
}

static void sha512_compress(uint64_t state[8], const uint8_t block[128]) {
    uint64_t w[80];
    uint64_t a, b, c, d, e, f, g, h;
    int t, i;
    for (t = 0; t < 16; t++) {
        uint64_t v = 0;
        for (i = 0; i < 8; i++) v = (v << 8) | block[t * 8 + i];
        w[t] = v;
    }
    for (t = 16; t < 80; t++) {
        uint64_t s0 = rotr64(w[t - 15], 1) ^ rotr64(w[t - 15], 8) ^ (w[t - 15] >> 7);
        uint64_t s1 = rotr64(w[t - 2], 19) ^ rotr64(w[t - 2], 61) ^ (w[t - 2] >> 6);
        w[t] = w[t - 16] + s0 + w[t - 7] + s1;
    }
    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];
    for (t = 0; t < 80; t++) {
        uint64_t s1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = h + s1 + ch + NL_SHA512_K[t] + w[t];
        uint64_t s0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = s0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    nl_wipe(w, sizeof(w));
}

void nl_sha512_init(nl_sha512_ctx *ctx) {
    static const uint64_t iv[8] = {
        0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL
    };
    memcpy(ctx->state, iv, sizeof(iv));
    ctx->total_bytes = 0;
    ctx->block_len = 0;
    memset(ctx->block, 0, sizeof(ctx->block));
}

void nl_sha512_update(nl_sha512_ctx *ctx, const uint8_t *data, size_t len) {
    ctx->total_bytes += (uint64_t)len;
    while (len > 0) {
        size_t take = NL_SHA512_BLOCK_BYTES - ctx->block_len;
        if (take > len) take = len;
        memcpy(ctx->block + ctx->block_len, data, take);
        ctx->block_len += take;
        data += take;
        len -= take;
        if (ctx->block_len == NL_SHA512_BLOCK_BYTES) {
            sha512_compress(ctx->state, ctx->block);
            ctx->block_len = 0;
        }
    }
}

void nl_sha512_final(nl_sha512_ctx *ctx, uint8_t out[NL_SHA512_BYTES]) {
    /* Longitud en bits big-endian de 128 bits; los mensajes aki estan muy
     * por debajo de 2^64 bits, pero la palabra alta se sigue emitiendo
     * bien para total_bytes < 2^61. */
    uint64_t bit_len_lo = ctx->total_bytes << 3;
    uint64_t bit_len_hi = ctx->total_bytes >> 61;
    size_t i = ctx->block_len;
    int j;
    ctx->block[i++] = 0x80;
    if (i > NL_SHA512_BLOCK_BYTES - 16) {
        while (i < NL_SHA512_BLOCK_BYTES) ctx->block[i++] = 0;
        sha512_compress(ctx->state, ctx->block);
        i = 0;
    }
    while (i < NL_SHA512_BLOCK_BYTES - 16) ctx->block[i++] = 0;
    for (j = 7; j >= 0; j--) ctx->block[i++] = (uint8_t)(bit_len_hi >> (8 * j));
    for (j = 7; j >= 0; j--) ctx->block[i++] = (uint8_t)(bit_len_lo >> (8 * j));
    sha512_compress(ctx->state, ctx->block);
    for (j = 0; j < 8; j++) {
        int k;
        for (k = 0; k < 8; k++)
            out[j * 8 + k] = (uint8_t)(ctx->state[j] >> (56 - 8 * k));
    }
    nl_wipe(ctx, sizeof(*ctx));
}

nl_status nl_sha512(uint8_t out[NL_SHA512_BYTES], const uint8_t *data, size_t len) {
    nl_sha512_ctx ctx;
    if (out == NULL || (data == NULL && len > 0)) return NL_ERR_INVALID;
    nl_sha512_init(&ctx);
    if (len > 0) nl_sha512_update(&ctx, data, len);
    nl_sha512_final(&ctx, out);
    return NL_OK;
}
