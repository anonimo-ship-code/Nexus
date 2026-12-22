/* SPDX-License-Identifier: CC0-1.0
 * X25519 echo desde RFC 7748 (Montgomery ladder, section 5) para Nexus
 * Desktop Lite; nada de codigo de terceros. Los intercambios de la
 * ladder van enmascarados, al escalar se le hace clamp esactamente
 * como dice RFC 7748, el bit de arriba de la coordenada u se
 * enmascara, i un resultado todo ceros (clave small-order del otro
 * lado) se rechaza, como pide el comportamiento contributivo de
 * RFC 7748 section 6.1. */
#include "nexus_lite/crypto.h"

#include "fe25519.h"

#include <string.h>

nl_status nl_x25519(uint8_t out[NL_X25519_BYTES],
                    const uint8_t scalar[NL_X25519_BYTES],
                    const uint8_t u[NL_X25519_BYTES]) {
    uint8_t k[32];
    uint8_t u_masked[32];
    nl_fe x1, x2, z2, x3, z3;
    nl_fe a, aa, b, bb, e, c, d, da, cb, tmp, a24;
    uint32_t swap = 0;
    uint8_t acc = 0;
    int t, i;

    if (out == NULL || scalar == NULL || u == NULL) return NL_ERR_INVALID;

    memcpy(k, scalar, 32);
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    memcpy(u_masked, u, 32);
    u_masked[31] &= 127; /* RFC 7748: enmascara el bit mas significativo */
    nl_fe_load(&x1, u_masked);
    nl_fe_reduce_once(&x1); /* u puede estar en [p, 2^255) */

    nl_fe_one(&x2);
    nl_fe_zero(&z2);
    x3 = x1;
    nl_fe_one(&z3);
    nl_fe_from_u32(&a24, 121665); /* (486662 - 2) / 4 */

    for (t = 254; t >= 0; t--) {
        uint32_t kt = (uint32_t)((k[t >> 3] >> (t & 7)) & 1u);
        swap ^= kt;
        nl_fe_cswap(&x2, &x3, 0u - swap);
        nl_fe_cswap(&z2, &z3, 0u - swap);
        swap = kt;

        nl_fe_add(&a, &x2, &z2);
        nl_fe_sqr(&aa, &a);
        nl_fe_sub(&b, &x2, &z2);
        nl_fe_sqr(&bb, &b);
        nl_fe_sub(&e, &aa, &bb);
        nl_fe_add(&c, &x3, &z3);
        nl_fe_sub(&d, &x3, &z3);
        nl_fe_mul(&da, &d, &a);
        nl_fe_mul(&cb, &c, &b);
        nl_fe_add(&tmp, &da, &cb);
        nl_fe_sqr(&x3, &tmp);
        nl_fe_sub(&tmp, &da, &cb);
        nl_fe_sqr(&tmp, &tmp);
        nl_fe_mul(&z3, &x1, &tmp);
        nl_fe_mul(&x2, &aa, &bb);
        nl_fe_mul(&tmp, &a24, &e);
        nl_fe_add(&tmp, &aa, &tmp);
        nl_fe_mul(&z2, &e, &tmp);
    }
    nl_fe_cswap(&x2, &x3, 0u - swap);
    nl_fe_cswap(&z2, &z3, 0u - swap);

    nl_fe_inv(&tmp, &z2); /* inv(0) = 0 aki, i eso da el resultado cero */
    nl_fe_mul(&x2, &x2, &tmp);
    nl_fe_store(out, &x2);

    for (i = 0; i < 32; i++) acc = (uint8_t)(acc | out[i]);

    nl_wipe(k, sizeof(k));
    nl_wipe(u_masked, sizeof(u_masked));
    nl_wipe(&x1, sizeof(x1)); nl_wipe(&x2, sizeof(x2));
    nl_wipe(&z2, sizeof(z2)); nl_wipe(&x3, sizeof(x3));
    nl_wipe(&z3, sizeof(z3)); nl_wipe(&a, sizeof(a));
    nl_wipe(&aa, sizeof(aa)); nl_wipe(&b, sizeof(b));
    nl_wipe(&bb, sizeof(bb)); nl_wipe(&e, sizeof(e));
    nl_wipe(&c, sizeof(c)); nl_wipe(&d, sizeof(d));
    nl_wipe(&da, sizeof(da)); nl_wipe(&cb, sizeof(cb));
    nl_wipe(&tmp, sizeof(tmp)); nl_wipe(&a24, sizeof(a24));

    if (acc == 0) {
        nl_wipe(out, NL_X25519_BYTES);
        return NL_ERR_SMALL_ORDER;
    }
    return NL_OK;
}

nl_status nl_x25519_base(uint8_t out[NL_X25519_BYTES],
                         const uint8_t scalar[NL_X25519_BYTES]) {
    uint8_t base[NL_X25519_BYTES];
    memset(base, 0, sizeof(base));
    base[0] = 9;
    return nl_x25519(out, scalar, base);
}
