/* SPDX-License-Identifier: CC0-1.0
 * Internal Keccak sponge (FIPS 202) for Nexus Desktop Lite ML-KEM-1024.
 * Written from the FIPS 202 specification for this project; no third-party
 * code. Not part of the public API: only src/mlkem1024.c includes this.
 *
 * Provides exactly what FIPS 203 needs: SHA3-256 (H), SHA3-512 (G),
 * SHAKE128 (XOF for SampleNTT) and SHAKE256 (PRF and J). Fixed-size
 * context, no allocation, no global state. Callers wipe the context when
 * the absorbed data was secret (the one-shot helpers wipe theirs). */
#ifndef NEXUS_LITE_KECCAK_INTERNAL_H
#define NEXUS_LITE_KECCAK_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t state[25]; /* Keccak-f[1600] lanes, index x + 5*y */
    size_t rate;        /* sponge rate in bytes */
    size_t pos;         /* byte offset within the current rate block */
    uint8_t suffix;     /* delimited suffix byte (0x06 SHA3, 0x1f SHAKE) */
    int squeezing;      /* 0 while absorbing, 1 once padding is applied */
} nl_keccak_ctx;

/* rate/suffix pairs: SHA3-256 and SHAKE256: 136; SHA3-512: 72;
 * SHAKE128: 168. Prefer the named initialisers below. */
void nl_keccak_init(nl_keccak_ctx *ctx, size_t rate, uint8_t suffix);
void nl_sha3_256_init(nl_keccak_ctx *ctx);
void nl_sha3_512_init(nl_keccak_ctx *ctx);
void nl_shake128_init(nl_keccak_ctx *ctx);
void nl_shake256_init(nl_keccak_ctx *ctx);

/* Absorb len bytes. Must not be called after squeezing has started. */
void nl_keccak_absorb(nl_keccak_ctx *ctx, const uint8_t *data, size_t len);

/* Squeeze len bytes; the first call applies the FIPS 202 padding
 * (delimited suffix, then pad10*1). May be called repeatedly to stream
 * output (SampleNTT rejection sampling relies on this). */
void nl_keccak_squeeze(nl_keccak_ctx *ctx, uint8_t *out, size_t len);

/* One-shot helpers. data may be NULL only when len == 0. The internal
 * context is wiped before return. */
void nl_sha3_256(uint8_t out[32], const uint8_t *data, size_t len);
void nl_sha3_512(uint8_t out[64], const uint8_t *data, size_t len);
void nl_shake128(uint8_t *out, size_t out_len, const uint8_t *data, size_t len);
void nl_shake256(uint8_t *out, size_t out_len, const uint8_t *data, size_t len);

#endif /* NEXUS_LITE_KECCAK_INTERNAL_H */
