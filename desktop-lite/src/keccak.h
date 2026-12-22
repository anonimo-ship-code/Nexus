/* SPDX-License-Identifier: CC0-1.0
 * Esponja Keccak interna (FIPS 202) para el ML-KEM-1024 de Nexus
 * Desktop Lite. Echa desde la especificacion FIPS 202 para este
 * proyecto; nada de codigo de terceros. No forma parte de la API
 * publica: solo lo incluye src/mlkem1024.c.
 *
 * Da esactamente lo ke necesita FIPS 203: SHA3-256 (H), SHA3-512 (G),
 * SHAKE128 (XOF para SampleNTT) i SHAKE256 (PRF i J). Contexto de
 * tamaño fijo, sin asignacion, sin estado global. El ke llama borra el
 * contexto cuando los datos absorbidos eran secretos (los helpers de
 * una sola vez borran el suyo). */
#ifndef NEXUS_LITE_KECCAK_INTERNAL_H
#define NEXUS_LITE_KECCAK_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t state[25]; /* lanes Keccak-f[1600], indice x + 5*y */
    size_t rate;        /* rate de la esponja en bytes */
    size_t pos;         /* desplazamiento en bytes dentro del bloque rate actual */
    uint8_t suffix;     /* byte de sufijo delimitado (0x06 SHA3, 0x1f SHAKE) */
    int squeezing;      /* 0 mientras absorbe, 1 cuando ya se a aplicado el padding */
} nl_keccak_ctx;

/* Parejas rate/suffix: SHA3-256 i SHAKE256: 136; SHA3-512: 72;
 * SHAKE128: 168. Mejor usar los inicializadores con nombre de abajo. */
void nl_keccak_init(nl_keccak_ctx *ctx, size_t rate, uint8_t suffix);
void nl_sha3_256_init(nl_keccak_ctx *ctx);
void nl_sha3_512_init(nl_keccak_ctx *ctx);
void nl_shake128_init(nl_keccak_ctx *ctx);
void nl_shake256_init(nl_keccak_ctx *ctx);

/* Absorbe len bytes. No se puede llamar despues de ke aya empezado el squeezing. */
void nl_keccak_absorb(nl_keccak_ctx *ctx, const uint8_t *data, size_t len);

/* Saca len bytes con squeeze; la primera llamada aplica el padding de
 * FIPS 202 (sufijo delimitado, luego pad10*1). Se puede llamar varias
 * veces para ir sacando la salida a chorro (el muestreo por rechazo de
 * SampleNTT depende de esto). */
void nl_keccak_squeeze(nl_keccak_ctx *ctx, uint8_t *out, size_t len);

/* Helpers de una sola vez. data solo puede ser NULL cuando len == 0.
 * El contexto interno se borra antes de volver. */
void nl_sha3_256(uint8_t out[32], const uint8_t *data, size_t len);
void nl_sha3_512(uint8_t out[64], const uint8_t *data, size_t len);
void nl_shake128(uint8_t *out, size_t out_len, const uint8_t *data, size_t len);
void nl_shake256(uint8_t *out, size_t out_len, const uint8_t *data, size_t len);

#endif /* NEXUS_LITE_KECCAK_INTERNAL_H */
