/* SPDX-License-Identifier: CC0-1.0
 * Internal GF(2^255-19) arithmetic for X25519/Ed25519. Written from the
 * field definition in RFC 7748 / RFC 8032 for Nexus Desktop Lite.
 * Representation: 8 little-endian 32-bit limbs, always fully reduced
 * (value < p) after every operation. Multiplication splits limbs into
 * 16-bit halves so every partial product and column sum fits in 64 bits:
 * no __int128, so the same code builds for 32-bit (Pentium III) targets.
 * This favours auditability over speed; see README.md for the cost note.
 * Selections use masks, never branches on secret data. */
#ifndef NEXUS_LITE_FE25519_H
#define NEXUS_LITE_FE25519_H

#include <stdint.h>

typedef struct {
    uint32_t v[8];
} nl_fe;

/* Curve constants, derived from their definitions (see fe25519.c). */
extern const nl_fe nl_fe_d;  /* -121665/121666 mod p */
extern const nl_fe nl_fe_d2; /* 2*d mod p */
extern const nl_fe nl_fe_i;  /* sqrt(-1) = 2^((p-1)/4) mod p */

void nl_fe_zero(nl_fe *r);
void nl_fe_one(nl_fe *r);
void nl_fe_from_u32(nl_fe *r, uint32_t x);
/* Load/store 32 little-endian bytes. Load does not reduce: the caller
 * must mask/check the encoding first (value must be < p afterwards,
 * except X25519 u-coordinates which are reduced by nl_fe_reduce_once). */
void nl_fe_load(nl_fe *r, const uint8_t in[32]);
void nl_fe_store(uint8_t out[32], const nl_fe *a);
/* One conditional subtraction of p; enough for any value < 2^255. */
void nl_fe_reduce_once(nl_fe *r);
int nl_fe_lt_p(const nl_fe *a); /* 1 if a < p (a as loaded, unreduced) */

void nl_fe_add(nl_fe *r, const nl_fe *a, const nl_fe *b);
void nl_fe_sub(nl_fe *r, const nl_fe *a, const nl_fe *b);
void nl_fe_neg(nl_fe *r, const nl_fe *a);
void nl_fe_mul(nl_fe *r, const nl_fe *a, const nl_fe *b);
void nl_fe_sqr(nl_fe *r, const nl_fe *a);
void nl_fe_inv(nl_fe *r, const nl_fe *a);              /* a^(p-2); inv(0)=0 */
void nl_fe_pow_p58(nl_fe *r, const nl_fe *a);          /* a^((p-5)/8) */

int nl_fe_is_zero(const nl_fe *a);  /* 1/0, constant-time */
int nl_fe_equal(const nl_fe *a, const nl_fe *b);
int nl_fe_is_odd(const nl_fe *a);
/* mask must be 0 or 0xffffffff. */
void nl_fe_cmov(nl_fe *r, const nl_fe *a, uint32_t mask);
void nl_fe_cswap(nl_fe *a, nl_fe *b, uint32_t mask);

#endif
