/* SPDX-License-Identifier: CC0-1.0
 * Ed25519 echo desde RFC 8032 para Nexus Desktop Lite; nada de codigo
 * de terceros. Los puntos usan coordenadas twisted-Edwards estendidas
 * (a = -1): las formulas de suma/doblar son las formulas completas de
 * siempre para esta forma de curva, calculadas con la aritmetica de
 * campo de fe25519.c. La aritmetica de escalares modulo el orden del
 * grupo L es una reduccion bit a bit con iteraciones fijas. La
 * verificacion es estricta (ver crypto.h): solo codificaciones
 * canonicas, S < L, i A/R small-order rechazados. Las coordenadas del
 * punto base se calcularon desde By = 4/5 i la ecuacion de la curva. */
#include "nexus_lite/crypto.h"

#include "fe25519.h"

#include <string.h>

typedef struct {
    nl_fe x, y, z, t;
} nl_point;

/* Orden del grupo L = 2^252 + 27742317777372353535851937790883648493. */
static const uint8_t NL_L_BYTES[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

static const nl_fe NL_BX = {{0x8f25d51au, 0xc9562d60u, 0x9525a7b2u, 0x692cc760u,
                             0xfdd6dc5cu, 0xc0a4e231u, 0xcd6e53feu, 0x216936d3u}};
static const nl_fe NL_BY = {{0x66666658u, 0x66666666u, 0x66666666u, 0x66666666u,
                             0x66666666u, 0x66666666u, 0x66666666u, 0x66666666u}};

/* ---- escalares modulo L ---------------------------------------------- */

/* out = in mod L, in son 64 bytes little-endian. 512 iteraciones fijas. */
static void sc_reduce64(uint8_t out[32], const uint8_t in[64]) {
    uint32_t rem[8];
    uint32_t l_limb[8];
    int i, j;
    memset(rem, 0, sizeof(rem));
    for (i = 0; i < 8; i++)
        l_limb[i] = (uint32_t)NL_L_BYTES[i * 4] |
                    ((uint32_t)NL_L_BYTES[i * 4 + 1] << 8) |
                    ((uint32_t)NL_L_BYTES[i * 4 + 2] << 16) |
                    ((uint32_t)NL_L_BYTES[i * 4 + 3] << 24);
    for (i = 511; i >= 0; i--) {
        uint32_t carry = (uint32_t)((in[i >> 3] >> (i & 7)) & 1u);
        uint32_t diff[8];
        uint64_t borrow = 0;
        uint32_t mask;
        for (j = 0; j < 8; j++) {
            uint32_t next_carry = rem[j] >> 31;
            rem[j] = (rem[j] << 1) | carry;
            carry = next_carry;
        }
        /* aki rem < 2L, asi ke con una resta condicional vuelve a ser rem < L. */
        for (j = 0; j < 8; j++) {
            uint64_t cur = (uint64_t)rem[j] - l_limb[j] - borrow;
            diff[j] = (uint32_t)cur;
            borrow = (cur >> 63) & 1u;
        }
        mask = (uint32_t)borrow - 1u;
        for (j = 0; j < 8; j++) rem[j] = (diff[j] & mask) | (rem[j] & ~mask);
        nl_wipe(diff, sizeof(diff));
    }
    for (i = 0; i < 8; i++) {
        out[i * 4] = (uint8_t)rem[i];
        out[i * 4 + 1] = (uint8_t)(rem[i] >> 8);
        out[i * 4 + 2] = (uint8_t)(rem[i] >> 16);
        out[i * 4 + 3] = (uint8_t)(rem[i] >> 24);
    }
    nl_wipe(rem, sizeof(rem));
    nl_wipe(l_limb, sizeof(l_limb));
}

static int sc_lt_l(const uint8_t s[32]) {
    uint64_t borrow = 0;
    int i;
    for (i = 0; i < 8; i++) {
        uint32_t limb = (uint32_t)s[i * 4] | ((uint32_t)s[i * 4 + 1] << 8) |
                        ((uint32_t)s[i * 4 + 2] << 16) |
                        ((uint32_t)s[i * 4 + 3] << 24);
        uint32_t l_limb = (uint32_t)NL_L_BYTES[i * 4] |
                          ((uint32_t)NL_L_BYTES[i * 4 + 1] << 8) |
                          ((uint32_t)NL_L_BYTES[i * 4 + 2] << 16) |
                          ((uint32_t)NL_L_BYTES[i * 4 + 3] << 24);
        uint64_t cur = (uint64_t)limb - l_limb - borrow;
        borrow = (cur >> 63) & 1u;
    }
    return (int)borrow;
}

/* out = a * b mod L para a, b de 32 bytes little-endian (a puede ser
 * el escalar secreto con clamp, asta 2^255; el producto de 512 bits se
 * reduce esacto). */
static void sc_mulmod(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]) {
    uint32_t x[16], y[16];
    uint64_t acc[32];
    uint8_t product[64];
    int i, j, k;
    for (i = 0; i < 16; i++) {
        x[i] = (uint32_t)a[2 * i] | ((uint32_t)a[2 * i + 1] << 8);
        y[i] = (uint32_t)b[2 * i] | ((uint32_t)b[2 * i + 1] << 8);
    }
    memset(acc, 0, sizeof(acc));
    for (i = 0; i < 16; i++)
        for (j = 0; j < 16; j++)
            acc[i + j] += (uint64_t)x[i] * (uint64_t)y[j];
    for (k = 0; k < 31; k++) {
        uint64_t carry = acc[k] >> 16;
        acc[k] &= 0xffffu;
        acc[k + 1] += carry;
    }
    for (k = 0; k < 32; k++) {
        product[2 * k] = (uint8_t)acc[k];
        product[2 * k + 1] = (uint8_t)(acc[k] >> 8);
    }
    sc_reduce64(out, product);
    nl_wipe(x, sizeof(x));
    nl_wipe(y, sizeof(y));
    nl_wipe(acc, sizeof(acc));
    nl_wipe(product, sizeof(product));
}

/* out = a + b mod L, con a, b < L. */
static void sc_addmod(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]) {
    uint32_t sum[8], diff[8];
    uint64_t carry = 0, borrow = 0;
    uint32_t mask;
    int i;
    for (i = 0; i < 8; i++) {
        uint32_t av = (uint32_t)a[i * 4] | ((uint32_t)a[i * 4 + 1] << 8) |
                      ((uint32_t)a[i * 4 + 2] << 16) | ((uint32_t)a[i * 4 + 3] << 24);
        uint32_t bv = (uint32_t)b[i * 4] | ((uint32_t)b[i * 4 + 1] << 8) |
                      ((uint32_t)b[i * 4 + 2] << 16) | ((uint32_t)b[i * 4 + 3] << 24);
        uint64_t cur = (uint64_t)av + bv + carry;
        sum[i] = (uint32_t)cur;
        carry = cur >> 32;
    }
    for (i = 0; i < 8; i++) {
        uint32_t l_limb = (uint32_t)NL_L_BYTES[i * 4] |
                          ((uint32_t)NL_L_BYTES[i * 4 + 1] << 8) |
                          ((uint32_t)NL_L_BYTES[i * 4 + 2] << 16) |
                          ((uint32_t)NL_L_BYTES[i * 4 + 3] << 24);
        uint64_t cur = (uint64_t)sum[i] - l_limb - borrow;
        diff[i] = (uint32_t)cur;
        borrow = (cur >> 63) & 1u;
    }
    mask = (uint32_t)borrow - 1u;
    for (i = 0; i < 8; i++) {
        uint32_t v = (diff[i] & mask) | (sum[i] & ~mask);
        out[i * 4] = (uint8_t)v;
        out[i * 4 + 1] = (uint8_t)(v >> 8);
        out[i * 4 + 2] = (uint8_t)(v >> 16);
        out[i * 4 + 3] = (uint8_t)(v >> 24);
    }
    nl_wipe(sum, sizeof(sum));
    nl_wipe(diff, sizeof(diff));
}

/* ---- puntos ----------------------------------------------------------- */

static void point_identity(nl_point *p) {
    nl_fe_zero(&p->x);
    nl_fe_one(&p->y);
    nl_fe_one(&p->z);
    nl_fe_zero(&p->t);
}

static void point_base(nl_point *p) {
    p->x = NL_BX;
    p->y = NL_BY;
    nl_fe_one(&p->z);
    nl_fe_mul(&p->t, &p->x, &p->y);
}

static void point_add(nl_point *r, const nl_point *p, const nl_point *q) {
    nl_fe a, b, c, d, e, f, g, h, tmp1, tmp2;
    nl_fe_sub(&tmp1, &p->y, &p->x);
    nl_fe_sub(&tmp2, &q->y, &q->x);
    nl_fe_mul(&a, &tmp1, &tmp2);
    nl_fe_add(&tmp1, &p->y, &p->x);
    nl_fe_add(&tmp2, &q->y, &q->x);
    nl_fe_mul(&b, &tmp1, &tmp2);
    nl_fe_mul(&tmp1, &p->t, &q->t);
    nl_fe_mul(&c, &tmp1, &nl_fe_d2);
    nl_fe_mul(&tmp1, &p->z, &q->z);
    nl_fe_add(&d, &tmp1, &tmp1);
    nl_fe_sub(&e, &b, &a);
    nl_fe_sub(&f, &d, &c);
    nl_fe_add(&g, &d, &c);
    nl_fe_add(&h, &b, &a);
    nl_fe_mul(&r->x, &e, &f);
    nl_fe_mul(&r->y, &g, &h);
    nl_fe_mul(&r->t, &e, &h);
    nl_fe_mul(&r->z, &f, &g);
    nl_wipe(&a, sizeof(a)); nl_wipe(&b, sizeof(b));
    nl_wipe(&c, sizeof(c)); nl_wipe(&d, sizeof(d));
    nl_wipe(&e, sizeof(e)); nl_wipe(&f, sizeof(f));
    nl_wipe(&g, sizeof(g)); nl_wipe(&h, sizeof(h));
    nl_wipe(&tmp1, sizeof(tmp1)); nl_wipe(&tmp2, sizeof(tmp2));
}

static void point_double(nl_point *r, const nl_point *p) {
    nl_fe a, b, c, d, e, f, g, h, tmp;
    nl_fe_sqr(&a, &p->x);
    nl_fe_sqr(&b, &p->y);
    nl_fe_sqr(&tmp, &p->z);
    nl_fe_add(&c, &tmp, &tmp);
    nl_fe_neg(&d, &a);
    nl_fe_add(&tmp, &p->x, &p->y);
    nl_fe_sqr(&tmp, &tmp);
    nl_fe_sub(&tmp, &tmp, &a);
    nl_fe_sub(&e, &tmp, &b);
    nl_fe_add(&g, &d, &b);
    nl_fe_sub(&f, &g, &c);
    nl_fe_sub(&h, &d, &b);
    nl_fe_mul(&r->x, &e, &f);
    nl_fe_mul(&r->y, &g, &h);
    nl_fe_mul(&r->t, &e, &h);
    nl_fe_mul(&r->z, &f, &g);
    nl_wipe(&a, sizeof(a)); nl_wipe(&b, sizeof(b));
    nl_wipe(&c, sizeof(c)); nl_wipe(&d, sizeof(d));
    nl_wipe(&e, sizeof(e)); nl_wipe(&f, sizeof(f));
    nl_wipe(&g, sizeof(g)); nl_wipe(&h, sizeof(h));
    nl_wipe(&tmp, sizeof(tmp));
}

/* r = scalar * p, scalar de 32 bytes little-endian. Siempre se suma i
 * se elige con mascara, asi la secuencia de operaciones no depende de
 * los bits del escalar. */
static void point_scalarmult(nl_point *r, const uint8_t scalar[32],
                             const nl_point *p) {
    nl_point result, tmp;
    int bit;
    point_identity(&result);
    for (bit = 255; bit >= 0; bit--) {
        uint32_t mask = 0u - (uint32_t)((scalar[bit >> 3] >> (bit & 7)) & 1u);
        point_double(&result, &result);
        point_add(&tmp, &result, p);
        nl_fe_cmov(&result.x, &tmp.x, mask);
        nl_fe_cmov(&result.y, &tmp.y, mask);
        nl_fe_cmov(&result.z, &tmp.z, mask);
        nl_fe_cmov(&result.t, &tmp.t, mask);
    }
    *r = result;
    nl_wipe(&result, sizeof(result));
    nl_wipe(&tmp, sizeof(tmp));
}

static void point_encode(uint8_t out[32], const nl_point *p) {
    nl_fe zinv, x, y;
    nl_fe_inv(&zinv, &p->z);
    nl_fe_mul(&x, &p->x, &zinv);
    nl_fe_mul(&y, &p->y, &zinv);
    nl_fe_store(out, &y);
    out[31] = (uint8_t)(out[31] | (uint8_t)(nl_fe_is_odd(&x) << 7));
    nl_wipe(&zinv, sizeof(zinv));
    nl_wipe(&x, sizeof(x));
    nl_wipe(&y, sizeof(y));
}

/* Decodifica una codificacion canonica. Debuelve 1 si va bien i 0 si
 * no vale: y >= p, no ay raiz cuadrada (no esta en la curva), o x == 0
 * con el bit de signo a 1. */
static int point_decode(nl_point *p, const uint8_t in[32]) {
    uint8_t y_bytes[32];
    uint32_t sign = (uint32_t)(in[31] >> 7);
    nl_fe y, yy, u, v, v2, v3, v7, x, tmp, neg_u, x_i, neg_x;
    int eq_u, eq_neg_u, valid;

    memcpy(y_bytes, in, 32);
    y_bytes[31] &= 127;
    nl_fe_load(&y, y_bytes);
    if (!nl_fe_lt_p(&y)) {
        nl_wipe(y_bytes, sizeof(y_bytes));
        return 0;
    }
    nl_fe_sqr(&yy, &y);
    nl_fe_one(&tmp);
    nl_fe_sub(&u, &yy, &tmp);          /* u = y^2 - 1 */
    nl_fe_mul(&v, &yy, &nl_fe_d);
    nl_fe_add(&v, &v, &tmp);           /* v = d*y^2 + 1 */
    nl_fe_sqr(&v2, &v);
    nl_fe_mul(&v3, &v2, &v);
    nl_fe_sqr(&tmp, &v3);
    nl_fe_mul(&v7, &tmp, &v);          /* v^7 */
    nl_fe_mul(&tmp, &u, &v7);
    nl_fe_pow_p58(&tmp, &tmp);         /* (u v^7)^((p-5)/8) */
    nl_fe_mul(&x, &u, &v3);
    nl_fe_mul(&x, &x, &tmp);           /* x candidato */
    nl_fe_sqr(&tmp, &x);
    nl_fe_mul(&tmp, &v, &tmp);         /* v x^2 */
    eq_u = nl_fe_equal(&tmp, &u);
    nl_fe_neg(&neg_u, &u);
    eq_neg_u = nl_fe_equal(&tmp, &neg_u);
    nl_fe_mul(&x_i, &x, &nl_fe_i);
    nl_fe_cmov(&x, &x_i, 0u - (uint32_t)(eq_neg_u & (eq_u ^ 1)));
    valid = eq_u | eq_neg_u;
    if (nl_fe_is_zero(&x) && sign == 1u) valid = 0;
    if ((uint32_t)nl_fe_is_odd(&x) != sign) {
        nl_fe_neg(&neg_x, &x);
        x = neg_x;
        nl_wipe(&neg_x, sizeof(neg_x));
    }
    p->x = x;
    p->y = y;
    nl_fe_one(&p->z);
    nl_fe_mul(&p->t, &x, &y);

    nl_wipe(y_bytes, sizeof(y_bytes));
    nl_wipe(&y, sizeof(y)); nl_wipe(&yy, sizeof(yy));
    nl_wipe(&u, sizeof(u)); nl_wipe(&v, sizeof(v));
    nl_wipe(&v2, sizeof(v2)); nl_wipe(&v3, sizeof(v3));
    nl_wipe(&v7, sizeof(v7)); nl_wipe(&x, sizeof(x));
    nl_wipe(&tmp, sizeof(tmp)); nl_wipe(&neg_u, sizeof(neg_u));
    nl_wipe(&x_i, sizeof(x_i));
    return valid;
}

/* 1 si [8]p es la identidad, osea ke p tiene orden pequeño (divide a 8). */
static int point_is_small_order(const nl_point *p) {
    nl_point q = *p;
    int result;
    point_double(&q, &q);
    point_double(&q, &q);
    point_double(&q, &q);
    result = nl_fe_is_zero(&q.x) & nl_fe_equal(&q.y, &q.z);
    nl_wipe(&q, sizeof(q));
    return result;
}

static int point_equal(const nl_point *p, const nl_point *q) {
    nl_fe left, right;
    int eq_x, eq_y;
    nl_fe_mul(&left, &p->x, &q->z);
    nl_fe_mul(&right, &q->x, &p->z);
    eq_x = nl_fe_equal(&left, &right);
    nl_fe_mul(&left, &p->y, &q->z);
    nl_fe_mul(&right, &q->y, &p->z);
    eq_y = nl_fe_equal(&left, &right);
    nl_wipe(&left, sizeof(left));
    nl_wipe(&right, sizeof(right));
    return eq_x & eq_y;
}

/* ---- API publica ------------------------------------------------------- */

/* Estiende la seed: escalar a con clamp i prefijo de nonce, segun RFC 8032. */
static void expand_seed(uint8_t a[32], uint8_t prefix[32],
                        const uint8_t seed[NL_ED25519_SEED_BYTES]) {
    uint8_t h[NL_SHA512_BYTES];
    (void)nl_sha512(h, seed, NL_ED25519_SEED_BYTES);
    memcpy(a, h, 32);
    memcpy(prefix, h + 32, 32);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    nl_wipe(h, sizeof(h));
}

nl_status nl_ed25519_public_from_seed(uint8_t public_key[NL_ED25519_PUBLIC_BYTES],
                                      const uint8_t seed[NL_ED25519_SEED_BYTES]) {
    uint8_t a[32], prefix[32];
    nl_point base, pub;
    if (public_key == NULL || seed == NULL) return NL_ERR_INVALID;
    expand_seed(a, prefix, seed);
    point_base(&base);
    point_scalarmult(&pub, a, &base);
    point_encode(public_key, &pub);
    nl_wipe(a, sizeof(a));
    nl_wipe(prefix, sizeof(prefix));
    nl_wipe(&base, sizeof(base));
    nl_wipe(&pub, sizeof(pub));
    return NL_OK;
}

nl_status nl_ed25519_sign(uint8_t signature[NL_ED25519_SIGNATURE_BYTES],
                          const uint8_t seed[NL_ED25519_SEED_BYTES],
                          const uint8_t *msg, size_t msg_len) {
    uint8_t a[32], prefix[32];
    uint8_t public_key[NL_ED25519_PUBLIC_BYTES];
    uint8_t hash[NL_SHA512_BYTES];
    uint8_t r[32], k[32], ka[32], s[32];
    nl_point base, point_r;
    nl_sha512_ctx ctx;

    if (signature == NULL || seed == NULL || (msg == NULL && msg_len > 0))
        return NL_ERR_INVALID;

    expand_seed(a, prefix, seed);
    point_base(&base);
    {
        nl_point pub;
        point_scalarmult(&pub, a, &base);
        point_encode(public_key, &pub);
        nl_wipe(&pub, sizeof(pub));
    }

    /* r = H(prefix || M) mod L, R = rB */
    nl_sha512_init(&ctx);
    nl_sha512_update(&ctx, prefix, 32);
    if (msg_len > 0) nl_sha512_update(&ctx, msg, msg_len);
    nl_sha512_final(&ctx, hash);
    sc_reduce64(r, hash);
    point_scalarmult(&point_r, r, &base);
    point_encode(signature, &point_r); /* R en signature[0..32) */

    /* k = H(R || A || M) mod L, S = r + k*a mod L */
    nl_sha512_init(&ctx);
    nl_sha512_update(&ctx, signature, 32);
    nl_sha512_update(&ctx, public_key, 32);
    if (msg_len > 0) nl_sha512_update(&ctx, msg, msg_len);
    nl_sha512_final(&ctx, hash);
    sc_reduce64(k, hash);
    sc_mulmod(ka, k, a);
    sc_addmod(s, r, ka);
    memcpy(signature + 32, s, 32);

    nl_wipe(a, sizeof(a));
    nl_wipe(prefix, sizeof(prefix));
    nl_wipe(hash, sizeof(hash));
    nl_wipe(r, sizeof(r));
    nl_wipe(k, sizeof(k));
    nl_wipe(ka, sizeof(ka));
    nl_wipe(s, sizeof(s));
    nl_wipe(&base, sizeof(base));
    nl_wipe(&point_r, sizeof(point_r));
    return NL_OK;
}

nl_status nl_ed25519_verify(const uint8_t public_key[NL_ED25519_PUBLIC_BYTES],
                            const uint8_t *msg, size_t msg_len,
                            const uint8_t signature[NL_ED25519_SIGNATURE_BYTES]) {
    nl_point point_a, point_r, base, lhs, rhs, ka;
    uint8_t hash[NL_SHA512_BYTES];
    uint8_t k[32];
    nl_sha512_ctx ctx;
    int ok;

    if (public_key == NULL || signature == NULL ||
        (msg == NULL && msg_len > 0))
        return NL_ERR_INVALID;
    if (!sc_lt_l(signature + 32)) return NL_ERR_AUTH;
    if (!point_decode(&point_a, public_key)) return NL_ERR_AUTH;
    if (!point_decode(&point_r, signature)) return NL_ERR_AUTH;
    if (point_is_small_order(&point_a) || point_is_small_order(&point_r))
        return NL_ERR_AUTH;

    nl_sha512_init(&ctx);
    nl_sha512_update(&ctx, signature, 32);
    nl_sha512_update(&ctx, public_key, 32);
    if (msg_len > 0) nl_sha512_update(&ctx, msg, msg_len);
    nl_sha512_final(&ctx, hash);
    sc_reduce64(k, hash);

    point_base(&base);
    point_scalarmult(&lhs, signature + 32, &base); /* [S]B */
    point_scalarmult(&ka, k, &point_a);            /* [k]A */
    point_add(&rhs, &point_r, &ka);                /* R + [k]A */
    ok = point_equal(&lhs, &rhs);

    nl_wipe(hash, sizeof(hash));
    nl_wipe(k, sizeof(k));
    nl_wipe(&point_a, sizeof(point_a));
    nl_wipe(&point_r, sizeof(point_r));
    nl_wipe(&base, sizeof(base));
    nl_wipe(&lhs, sizeof(lhs));
    nl_wipe(&rhs, sizeof(rhs));
    nl_wipe(&ka, sizeof(ka));
    return ok ? NL_OK : NL_ERR_AUTH;
}
