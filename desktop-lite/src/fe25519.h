/* SPDX-License-Identifier: CC0-1.0
 * Aritmetica interna GF(2^255-19) para X25519/Ed25519. Echa desde la
 * definicion de campo de RFC 7748 / RFC 8032 para Nexus Desktop Lite.
 * Representacion: 8 limbs de 32 bits little-endian, siempre reducidos
 * del todo (valor < p) despues de cada operacion. La multiplicacion
 * parte los limbs en mitades de 16 bits para ke cada producto parcial
 * i cada suma de columna quepan en 64 bits: sin __int128, asi el mismo
 * codigo compila para targets de 32 bits (Pentium III). Esto busca ke
 * se pueda auditar antes ke la velocidad; ver la nota de coste en
 * README.md. Las selecciones usan mascaras, nunca saltos segun datos
 * secretos. */
#ifndef NEXUS_LITE_FE25519_H
#define NEXUS_LITE_FE25519_H

#include <stdint.h>

typedef struct {
    uint32_t v[8];
} nl_fe;

/* Constantes de la curva, sacadas de sus definiciones (ver fe25519.c). */
extern const nl_fe nl_fe_d;  /* -121665/121666 mod p */
extern const nl_fe nl_fe_d2; /* 2*d mod p */
extern const nl_fe nl_fe_i;  /* sqrt(-1) = 2^((p-1)/4) mod p */

void nl_fe_zero(nl_fe *r);
void nl_fe_one(nl_fe *r);
void nl_fe_from_u32(nl_fe *r, uint32_t x);
/* Carga/guarda 32 bytes little-endian. La carga no reduce: el ke llama
 * tiene ke enmascarar/comprovar la codificacion antes (despues el
 * valor tiene ke ser < p, escepto las coordenadas u de X25519 ke las
 * reduce nl_fe_reduce_once). */
void nl_fe_load(nl_fe *r, const uint8_t in[32]);
void nl_fe_store(uint8_t out[32], const nl_fe *a);
/* Una resta condicional de p; basta para cualkier valor < 2^255. */
void nl_fe_reduce_once(nl_fe *r);
int nl_fe_lt_p(const nl_fe *a); /* 1 si a < p (a tal cual se cargo, sin reducir) */

void nl_fe_add(nl_fe *r, const nl_fe *a, const nl_fe *b);
void nl_fe_sub(nl_fe *r, const nl_fe *a, const nl_fe *b);
void nl_fe_neg(nl_fe *r, const nl_fe *a);
void nl_fe_mul(nl_fe *r, const nl_fe *a, const nl_fe *b);
void nl_fe_sqr(nl_fe *r, const nl_fe *a);
void nl_fe_inv(nl_fe *r, const nl_fe *a);              /* a^(p-2); inv(0)=0 */
void nl_fe_pow_p58(nl_fe *r, const nl_fe *a);          /* a^((p-5)/8) */

int nl_fe_is_zero(const nl_fe *a);  /* 1/0, tiempo constante */
int nl_fe_equal(const nl_fe *a, const nl_fe *b);
int nl_fe_is_odd(const nl_fe *a);
/* mask tiene ke ser 0 o 0xffffffff. */
void nl_fe_cmov(nl_fe *r, const nl_fe *a, uint32_t mask);
void nl_fe_cswap(nl_fe *a, nl_fe *b, uint32_t mask);

#endif
