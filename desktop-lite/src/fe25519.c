/* SPDX-License-Identifier: CC0-1.0
 * Aritmetica GF(2^255-19) echa desde las definiciones de RFC 7748 /
 * RFC 8032 para Nexus Desktop Lite; nada de codigo de terceros.
 * Constantes: d = -121665 * inv(121666) mod p, 2d i sqrt(-1) se
 * calcularon desde esas formulas con aritmetica entera esacta. */
#include "fe25519.h"

#include "nexus_lite/crypto.h"

#include <string.h>

static const uint32_t NL_P_LIMBS[8] = {
    0xffffffedu, 0xffffffffu, 0xffffffffu, 0xffffffffu,
    0xffffffffu, 0xffffffffu, 0xffffffffu, 0x7fffffffu
};

const nl_fe nl_fe_d = {{0x135978a3u, 0x75eb4dcau, 0x4141d8abu, 0x00700a4du,
                        0x7779e898u, 0x8cc74079u, 0x2b6ffe73u, 0x52036ceeu}};
const nl_fe nl_fe_d2 = {{0x26b2f159u, 0xebd69b94u, 0x8283b156u, 0x00e0149au,
                         0xeef3d130u, 0x198e80f2u, 0x56dffce7u, 0x2406d9dcu}};
const nl_fe nl_fe_i = {{0x4a0ea0b0u, 0xc4ee1b27u, 0xad2fe478u, 0x2f431806u,
                        0x3dfbd7a7u, 0x2b4d0099u, 0x4fc1df0bu, 0x2b832480u}};

void nl_fe_zero(nl_fe *r) { memset(r->v, 0, sizeof(r->v)); }

void nl_fe_one(nl_fe *r) {
    nl_fe_zero(r);
    r->v[0] = 1;
}

void nl_fe_from_u32(nl_fe *r, uint32_t x) {
    nl_fe_zero(r);
    r->v[0] = x;
}

void nl_fe_load(nl_fe *r, const uint8_t in[32]) {
    int i;
    for (i = 0; i < 8; i++) {
        r->v[i] = (uint32_t)in[i * 4] | ((uint32_t)in[i * 4 + 1] << 8) |
                  ((uint32_t)in[i * 4 + 2] << 16) | ((uint32_t)in[i * 4 + 3] << 24);
    }
}

void nl_fe_store(uint8_t out[32], const nl_fe *a) {
    int i;
    for (i = 0; i < 8; i++) {
        out[i * 4] = (uint8_t)a->v[i];
        out[i * 4 + 1] = (uint8_t)(a->v[i] >> 8);
        out[i * 4 + 2] = (uint8_t)(a->v[i] >> 16);
        out[i * 4 + 3] = (uint8_t)(a->v[i] >> 24);
    }
}

/* Resta p si r >= p. r tiene ke ser < 2p (o < 2^255 para reduce_once). */
static void fe_cond_sub_p(nl_fe *r) {
    uint32_t diff[8];
    uint64_t borrow = 0;
    uint32_t mask;
    int i;
    for (i = 0; i < 8; i++) {
        uint64_t cur = (uint64_t)r->v[i] - NL_P_LIMBS[i] - borrow;
        diff[i] = (uint32_t)cur;
        borrow = (cur >> 63) & 1u; /* el underflow da la vuelta a un valor enorme */
    }
    mask = (uint32_t)borrow - 1u; /* borrow 0 -> todo unos (se coje diff) */
    for (i = 0; i < 8; i++) r->v[i] = (diff[i] & mask) | (r->v[i] & ~mask);
    nl_wipe(diff, sizeof(diff));
}

void nl_fe_reduce_once(nl_fe *r) { fe_cond_sub_p(r); }

int nl_fe_lt_p(const nl_fe *a) {
    uint64_t borrow = 0;
    int i;
    for (i = 0; i < 8; i++) {
        uint64_t cur = (uint64_t)a->v[i] - NL_P_LIMBS[i] - borrow;
        borrow = (cur >> 63) & 1u;
    }
    return (int)borrow; /* si sale borrow es ke a < p */
}

void nl_fe_add(nl_fe *r, const nl_fe *a, const nl_fe *b) {
    uint64_t carry = 0;
    int i;
    for (i = 0; i < 8; i++) {
        uint64_t cur = (uint64_t)a->v[i] + b->v[i] + carry;
        r->v[i] = (uint32_t)cur;
        carry = cur >> 32;
    }
    /* a, b < p asi ke la suma es < 2p i cabe en 256 bits. */
    fe_cond_sub_p(r);
}

void nl_fe_sub(nl_fe *r, const nl_fe *a, const nl_fe *b) {
    uint32_t diff[8];
    uint32_t sum[8];
    uint64_t borrow = 0;
    uint64_t carry = 0;
    uint32_t mask;
    int i;
    for (i = 0; i < 8; i++) {
        uint64_t cur = (uint64_t)a->v[i] - b->v[i] - borrow;
        diff[i] = (uint32_t)cur;
        borrow = (cur >> 63) & 1u;
    }
    for (i = 0; i < 8; i++) {
        uint64_t cur = (uint64_t)diff[i] + NL_P_LIMBS[i] + carry;
        sum[i] = (uint32_t)cur;
        carry = cur >> 32;
    }
    mask = 0u - (uint32_t)borrow; /* borrow -> se coje diff + p */
    for (i = 0; i < 8; i++) r->v[i] = (sum[i] & mask) | (diff[i] & ~mask);
    nl_wipe(diff, sizeof(diff));
    nl_wipe(sum, sizeof(sum));
}

int nl_fe_is_zero(const nl_fe *a) {
    uint32_t acc = 0;
    int i;
    for (i = 0; i < 8; i++) acc |= a->v[i];
    /* acc == 0 -> 1; acc != 0 -> 0 */
    return (int)(((acc | (0u - acc)) >> 31) ^ 1u);
}

int nl_fe_equal(const nl_fe *a, const nl_fe *b) {
    uint32_t acc = 0;
    int i;
    for (i = 0; i < 8; i++) acc |= a->v[i] ^ b->v[i];
    return (int)(((acc | (0u - acc)) >> 31) ^ 1u);
}

int nl_fe_is_odd(const nl_fe *a) { return (int)(a->v[0] & 1u); }

void nl_fe_neg(nl_fe *r, const nl_fe *a) {
    nl_fe p;
    uint32_t zero_mask;
    int i;
    zero_mask = 0u - (uint32_t)nl_fe_is_zero(a); /* antes de ke r pueda ser el mismo ke a */
    memcpy(p.v, NL_P_LIMBS, sizeof(p.v));
    nl_fe_sub(r, &p, a); /* p - a, en 1..p; vale p cuando a == 0 */
    for (i = 0; i < 8; i++) r->v[i] &= ~zero_mask;
    nl_wipe(&p, sizeof(p));
}

void nl_fe_cmov(nl_fe *r, const nl_fe *a, uint32_t mask) {
    int i;
    for (i = 0; i < 8; i++) r->v[i] = (a->v[i] & mask) | (r->v[i] & ~mask);
}

void nl_fe_cswap(nl_fe *a, nl_fe *b, uint32_t mask) {
    int i;
    for (i = 0; i < 8; i++) {
        uint32_t t = mask & (a->v[i] ^ b->v[i]);
        a->v[i] ^= t;
        b->v[i] ^= t;
    }
}

void nl_fe_mul(nl_fe *r, const nl_fe *a, const nl_fe *b) {
    uint32_t x[16], y[16];
    uint64_t acc[33];
    uint64_t res[16];
    uint32_t limb16[16];
    int i, j, k, iter;

    for (i = 0; i < 8; i++) {
        x[2 * i] = a->v[i] & 0xffffu;
        x[2 * i + 1] = a->v[i] >> 16;
        y[2 * i] = b->v[i] & 0xffffu;
        y[2 * i + 1] = b->v[i] >> 16;
    }
    memset(acc, 0, sizeof(acc));
    for (i = 0; i < 16; i++)
        for (j = 0; j < 16; j++)
            acc[i + j] += (uint64_t)x[i] * (uint64_t)y[j];
    /* Normaliza a limbs de 16 bits. Las sumas de columna se kedan por
     * debajo de 2^37, asi ke todos los intermedios caben de sobra en 64
     * bits tambien en un target de 32 bits. */
    for (k = 0; k < 32; k++) {
        uint64_t carry = acc[k] >> 16;
        acc[k] &= 0xffffu;
        acc[k + 1] += carry;
    }
    /* Se pliega usando 2^256 == 38 (mod p), i por eso 2^512 == 38^2. El
     * producto de dos elementos reducidos es < 2^510, asi ke acc[32] en
     * realidad es 0; el termino se deja para ke la reduccion salga bien
     * con cualkier entrada de 512 bits ke pueda sacar la normalizacion
     * de arriba. */
    for (k = 0; k < 16; k++) res[k] = acc[k] + 38u * acc[k + 16];
    res[0] += 38u * 38u * acc[32];
    /* Normaliza los acarreos i pliega lo ke se pasa de 2^256 metiendolo
     * otra vez como carry*38. El valor es < 11 * 2^256 antes del primer
     * pliegue, asi ke tres iteraciones fijas siempre yegan a un valor
     * < 2^256 + 418. */
    for (iter = 0; iter < 3; iter++) {
        uint64_t carry = 0;
        for (k = 0; k < 16; k++) {
            uint64_t cur = res[k] + carry;
            limb16[k] = (uint32_t)(cur & 0xffffu);
            carry = cur >> 16;
        }
        res[0] = (uint64_t)limb16[0] + carry * 38u;
        for (k = 1; k < 16; k++) res[k] = limb16[k];
    }
    for (i = 0; i < 8; i++)
        r->v[i] = limb16[2 * i] | (limb16[2 * i + 1] << 16);
    /* Valor < 2^256 + 418 i congruente con a*b; dos restas condicionales
     * de p siempre lo dejan en [0, p). */
    fe_cond_sub_p(r);
    fe_cond_sub_p(r);

    nl_wipe(x, sizeof(x));
    nl_wipe(y, sizeof(y));
    nl_wipe(acc, sizeof(acc));
    nl_wipe(res, sizeof(res));
    nl_wipe(limb16, sizeof(limb16));
}

void nl_fe_sqr(nl_fe *r, const nl_fe *a) { nl_fe_mul(r, a, a); }

static void fe_pow(nl_fe *r, const nl_fe *a, const uint32_t exp_limbs[8]) {
    nl_fe result, tmp;
    int bit;
    nl_fe_one(&result);
    for (bit = 255; bit >= 0; bit--) {
        uint32_t ebit = (exp_limbs[bit >> 5] >> (bit & 31)) & 1u;
        nl_fe_sqr(&result, &result);
        nl_fe_mul(&tmp, &result, a);
        nl_fe_cmov(&result, &tmp, 0u - ebit);
    }
    *r = result;
    nl_wipe(&result, sizeof(result));
    nl_wipe(&tmp, sizeof(tmp));
}

void nl_fe_inv(nl_fe *r, const nl_fe *a) {
    /* p - 2 = 2^255 - 21 */
    static const uint32_t exp_limbs[8] = {
        0xffffffebu, 0xffffffffu, 0xffffffffu, 0xffffffffu,
        0xffffffffu, 0xffffffffu, 0xffffffffu, 0x7fffffffu
    };
    fe_pow(r, a, exp_limbs);
}

void nl_fe_pow_p58(nl_fe *r, const nl_fe *a) {
    /* (p - 5) / 8 = 2^252 - 3 */
    static const uint32_t exp_limbs[8] = {
        0xfffffffdu, 0xffffffffu, 0xffffffffu, 0xffffffffu,
        0xffffffffu, 0xffffffffu, 0xffffffffu, 0x0fffffffu
    };
    fe_pow(r, a, exp_limbs);
}
