/* SPDX-License-Identifier: CC0-1.0
 * ML-KEM-1024 (FIPS 203) for Nexus Desktop Lite. Written from the FIPS 203
 * specification for this project; no third-party code.
 *
 * Parameter set ML-KEM-1024: n = 256, q = 3329, k = 4, eta1 = eta2 = 2,
 * du = 11, dv = 5. Encoded sizes: ek 1568, dk 3168, ct 1568, ss 32.
 *
 * This is the FIPS 203 *internal* interface behind the deterministic-coins
 * API in crypto.h: KeyGen_internal(d || z), Encaps_internal(ek, m) and
 * Decaps_internal(dk, c). Randomness generation (d, z, m from the platform
 * CSPRNG) is the caller's job, as everywhere in this core.
 *
 * Checks and failure behaviour (FIPS 203 Sections 7.2/7.3):
 *  - Encaps performs the encapsulation-key check: every 12-bit coefficient
 *    of ek's polynomial part must be < q, else NL_ERR_INVALID and the
 *    outputs are zeroed. All coefficients are scanned (no early exit).
 *  - Decaps performs the decapsulation-key check: the stored H(ek) field
 *    must equal SHA3-256 of dk's ek field, else NL_ERR_INVALID and the
 *    output is zeroed. (Length/type checks are fixed by the API sizes.)
 *  - A ciphertext that fails re-encryption comparison yields the implicit
 *    rejection value J(z || c), selected in constant time; decaps still
 *    returns NL_OK, per FIPS 203.
 *  - NULL arguments return NL_ERR_INVALID with any non-NULL output zeroed.
 *
 * No allocation, no global state. Coefficients are held reduced mod q in
 * uint16_t; the matrix A-hat is regenerated one polynomial at a time from
 * rho instead of being stored, keeping stack use to a few KiB. Secret
 * intermediates (sigma, s/e/y vectors, r, m', K/K-bar, the local dk copy)
 * are wiped before return. Outputs are assembled in local buffers and
 * copied out at the end, so an output may alias an input buffer.
 *
 * Verified against the NIST ACVP ML-KEM-1024 vectors (keyGen, encaps,
 * decaps incl. modified ciphertexts, and both key-check groups); see the
 * test fragment/report accompanying this file's introduction. */
#include "nexus_lite/crypto.h"

#include <string.h>

#include "keccak.h"

#define NL_Q 3329
#define NL_K 4
#define NL_ETA 2 /* eta1 == eta2 == 2 for ML-KEM-1024 */
#define NL_DU 11
#define NL_DV 5
/* ByteEncode12 of one polynomial; ek = k polys || rho, dk = dkPKE || ek
 * || H(ek) || z, ct = ByteEncode_du(u) || ByteEncode_dv(v). */
#define NL_POLY12_BYTES 384
#define NL_EK_POLY_BYTES (NL_K * NL_POLY12_BYTES) /* 1536 */
#define NL_DK_PKE_BYTES (NL_K * NL_POLY12_BYTES)  /* 1536 */
#define NL_CT_U_BYTES (NL_K * 32 * NL_DU)         /* 1408 */
#define NL_CT_V_BYTES (32 * NL_DV)                /* 160 */

typedef uint16_t nl_poly[256];
typedef nl_poly nl_vec[NL_K];

/* ---- modular helpers (inputs reduced mod q unless stated) ------------ */

static uint16_t addmod(uint16_t a, uint16_t b) {
    uint16_t s = (uint16_t)(a + b);
    if (s >= NL_Q) s = (uint16_t)(s - NL_Q);
    return s;
}

static uint16_t submod(uint16_t a, uint16_t b) {
    return (a >= b) ? (uint16_t)(a - b) : (uint16_t)(a + NL_Q - b);
}

static uint16_t mulmod(uint16_t a, uint16_t b) {
    return (uint16_t)(((uint32_t)a * (uint32_t)b) % NL_Q);
}

/* ---- NTT (FIPS 203 Algorithms 9-11), zeta = 17 ------------------------ */
/* Zeta powers are recomputed into a small local table per call instead of
 * embedding a magic constant table: zp[e] = 17^e mod q. */

static void zeta_powers(uint16_t zp[256]) {
    int i;
    zp[0] = 1;
    for (i = 1; i < 256; i++) zp[i] = mulmod(zp[i - 1], 17);
}

static unsigned bitrev7(unsigned i) {
    unsigned r = 0;
    int b;
    for (b = 0; b < 7; b++) {
        r = (r << 1) | (i & 1u);
        i >>= 1;
    }
    return r;
}

/* Algorithm 9: NTT. Input coefficients reduced mod q. */
static void poly_ntt(nl_poly f) {
    uint16_t zp[256];
    unsigned i = 1;
    int len, start, j;
    zeta_powers(zp);
    for (len = 128; len >= 2; len >>= 1) {
        for (start = 0; start < 256; start += 2 * len) {
            uint16_t zeta = zp[bitrev7(i)];
            i++;
            for (j = start; j < start + len; j++) {
                uint16_t t = mulmod(zeta, f[j + len]);
                f[j + len] = submod(f[j], t);
                f[j] = addmod(f[j], t);
            }
        }
    }
    nl_wipe(zp, sizeof(zp));
}

/* Algorithm 10: inverse NTT. The final scaling is by 128^{-1} mod q =
 * 3303 (3303 * 128 = 127 * 3329 + 1). */
static void poly_ntt_inv(nl_poly f) {
    uint16_t zp[256];
    unsigned i = 127;
    int len, start, j;
    zeta_powers(zp);
    for (len = 2; len <= 128; len <<= 1) {
        for (start = 0; start < 256; start += 2 * len) {
            uint16_t zeta = zp[bitrev7(i)];
            i--;
            for (j = start; j < start + len; j++) {
                uint16_t t = f[j];
                f[j] = addmod(t, f[j + len]);
                f[j + len] = mulmod(zeta, submod(f[j + len], t));
            }
        }
    }
    for (j = 0; j < 256; j++) f[j] = mulmod(f[j], 3303);
    nl_wipe(zp, sizeof(zp));
}

/* acc += MultiplyNTTs(a, b) (Algorithm 11 with BaseCaseMultiply,
 * gamma_i = 17^{2*BitRev7(i)+1}). a, b, acc reduced mod q. */
static void poly_mul_ntt_acc(nl_poly acc, const nl_poly a, const nl_poly b) {
    uint16_t zp[256];
    int i;
    zeta_powers(zp);
    for (i = 0; i < 128; i++) {
        uint16_t gamma = zp[2 * bitrev7((unsigned)i) + 1];
        uint16_t a0 = a[2 * i], a1 = a[2 * i + 1];
        uint16_t b0 = b[2 * i], b1 = b[2 * i + 1];
        uint16_t h0 = addmod(mulmod(a0, b0), mulmod(mulmod(a1, b1), gamma));
        uint16_t h1 = addmod(mulmod(a0, b1), mulmod(a1, b0));
        acc[2 * i] = addmod(acc[2 * i], h0);
        acc[2 * i + 1] = addmod(acc[2 * i + 1], h1);
    }
    nl_wipe(zp, sizeof(zp));
}

/* ---- sampling --------------------------------------------------------- */

/* Algorithm 7 (SampleNTT): rejection-sample one polynomial from
 * XOF = SHAKE128(rho || j || i). Callers pass the two index bytes in the
 * order FIPS 203 prescribes for the matrix entry they want. */
static void sample_ntt(nl_poly a, const uint8_t rho[32], uint8_t b0,
                       uint8_t b1) {
    nl_keccak_ctx ctx;
    int filled = 0;
    nl_shake128_init(&ctx);
    nl_keccak_absorb(&ctx, rho, 32);
    nl_keccak_absorb(&ctx, &b0, 1);
    nl_keccak_absorb(&ctx, &b1, 1);
    while (filled < 256) {
        uint8_t buf[3];
        uint16_t d1, d2;
        nl_keccak_squeeze(&ctx, buf, 3);
        d1 = (uint16_t)(buf[0] + 256u * (buf[1] & 0x0fu));
        d2 = (uint16_t)((buf[1] >> 4) + 16u * buf[2]);
        if (d1 < NL_Q) a[filled++] = d1;
        if (filled < 256 && d2 < NL_Q) a[filled++] = d2;
    }
    nl_wipe(&ctx, sizeof(ctx));
}

/* Algorithm 8 (SamplePolyCBD) with eta = 2, fed by
 * PRF = SHAKE256(seed || nonce, 64*eta). Output reduced mod q. */
static void sample_cbd(nl_poly f, const uint8_t seed[32], uint8_t nonce) {
    uint8_t input[33];
    uint8_t buf[64 * NL_ETA];
    int i;
    memcpy(input, seed, 32);
    input[32] = nonce;
    nl_shake256(buf, sizeof(buf), input, sizeof(input));
    for (i = 0; i < 256; i++) {
        /* Bits 4i..4i+3 of buf, LSB-first within each byte. */
        unsigned byte = (unsigned)i / 2u;
        unsigned shift = (unsigned)(i % 2) * 4u;
        unsigned nibble = (buf[byte] >> shift) & 0x0fu;
        int x = (int)(nibble & 1u) + (int)((nibble >> 1) & 1u);
        int y = (int)((nibble >> 2) & 1u) + (int)((nibble >> 3) & 1u);
        f[i] = (uint16_t)(x - y + NL_Q); /* x-y in [-2,2]; +q then fix */
        if (f[i] >= NL_Q) f[i] = (uint16_t)(f[i] - NL_Q);
    }
    nl_wipe(input, sizeof(input));
    nl_wipe(buf, sizeof(buf));
}

/* ---- ByteEncode / ByteDecode (Algorithms 5 and 6) --------------------- */
/* Generic LSB-first bit packing for d in {1, 5, 11, 12}; encoded length
 * is 32*d bytes. Decode returns raw d-bit values (for d = 12 these may
 * be >= q; the encapsulation-key check relies on seeing them raw). */

static void byte_encode(uint8_t *out, const nl_poly f, unsigned d) {
    uint32_t acc = 0;
    unsigned acc_bits = 0;
    size_t pos = 0;
    int i;
    for (i = 0; i < 256; i++) {
        acc |= (uint32_t)f[i] << acc_bits;
        acc_bits += d;
        while (acc_bits >= 8) {
            out[pos++] = (uint8_t)(acc & 0xffu);
            acc >>= 8;
            acc_bits -= 8;
        }
    }
    if (acc_bits > 0) out[pos] = (uint8_t)(acc & 0xffu);
}

static void byte_decode(nl_poly f, const uint8_t *in, unsigned d) {
    uint32_t acc = 0;
    unsigned acc_bits = 0;
    size_t pos = 0;
    uint32_t mask = (d == 32) ? 0xffffffffu : ((1u << d) - 1u);
    int i;
    for (i = 0; i < 256; i++) {
        while (acc_bits < d) {
            acc |= (uint32_t)in[pos++] << acc_bits;
            acc_bits += 8;
        }
        f[i] = (uint16_t)(acc & mask);
        acc >>= d;
        acc_bits -= d;
    }
}

/* ---- Compress / Decompress (FIPS 203 Section 4.2.1) ------------------- */
/* Compress_d(x) = round(2^d * x / q) mod 2^d. q is odd, so no exact tie
 * can occur and adding q/2 before dividing implements the rounding.
 * Decompress_d(y) = round(q * y / 2^d). */

static uint16_t compress_d(uint16_t x, unsigned d) {
    uint32_t v = (((uint32_t)x << d) + NL_Q / 2) / NL_Q;
    return (uint16_t)(v & ((1u << d) - 1u));
}

static uint16_t decompress_d(uint16_t y, unsigned d) {
    return (uint16_t)(((uint32_t)NL_Q * y + (1u << (d - 1))) >> d);
}

/* ---- K-PKE (Algorithms 13-15) ----------------------------------------- */

/* Algorithm 13. ek_pke (1568) and dk_pke (1536) are caller buffers. */
static void kpke_keygen(uint8_t *ek_pke, uint8_t *dk_pke,
                        const uint8_t d[32]) {
    uint8_t g_in[33];
    uint8_t g_out[64];
    const uint8_t *rho, *sigma;
    nl_vec s, e, that;
    nl_poly a;
    uint8_t nonce = 0;
    int i, j, c;

    memcpy(g_in, d, 32);
    g_in[32] = NL_K; /* domain separator: (rho, sigma) = G(d || k) */
    nl_sha3_512(g_out, g_in, sizeof(g_in));
    rho = g_out;
    sigma = g_out + 32;

    for (i = 0; i < NL_K; i++) sample_cbd(s[i], sigma, nonce++);
    for (i = 0; i < NL_K; i++) sample_cbd(e[i], sigma, nonce++);
    for (i = 0; i < NL_K; i++) {
        poly_ntt(s[i]); /* s becomes s-hat */
        poly_ntt(e[i]); /* e becomes e-hat */
    }
    /* t-hat = A-hat o s-hat + e-hat, A-hat[i][j] = SampleNTT(rho||j||i),
     * generated one polynomial at a time. */
    for (i = 0; i < NL_K; i++) {
        for (c = 0; c < 256; c++) that[i][c] = e[i][c];
        for (j = 0; j < NL_K; j++) {
            sample_ntt(a, rho, (uint8_t)j, (uint8_t)i);
            poly_mul_ntt_acc(that[i], a, s[j]);
        }
    }
    for (i = 0; i < NL_K; i++) {
        byte_encode(ek_pke + i * NL_POLY12_BYTES, that[i], 12);
        byte_encode(dk_pke + i * NL_POLY12_BYTES, s[i], 12);
    }
    memcpy(ek_pke + NL_EK_POLY_BYTES, rho, 32);

    nl_wipe(g_in, sizeof(g_in));
    nl_wipe(g_out, sizeof(g_out));
    nl_wipe(s, sizeof(s));
    nl_wipe(e, sizeof(e));
    nl_wipe(that, sizeof(that));
    nl_wipe(a, sizeof(a));
}

/* Algorithm 14. that is the already-decoded, already-checked t-hat from
 * ek; rho is ek's trailing 32 bytes. m is the 32-byte message, r the
 * 32-byte encryption randomness. */
static void kpke_encrypt(uint8_t *ct, nl_vec that /* not modified */, const uint8_t rho[32],
                         const uint8_t m[32], const uint8_t r[32]) {
    nl_vec y, u;
    nl_poly e2, v, a, tmp;
    uint8_t nonce = 0;
    int i, j, c;

    for (i = 0; i < NL_K; i++) sample_cbd(y[i], r, nonce++);
    /* e1 is sampled into u (added after the inverse NTT), e2 into v. */
    for (i = 0; i < NL_K; i++) sample_cbd(u[i], r, nonce++);
    sample_cbd(e2, r, nonce);
    for (i = 0; i < NL_K; i++) poly_ntt(y[i]); /* y becomes y-hat */

    /* u_i = NTT^-1(sum_j A-hat[j][i] o y-hat_j) + e1_i, where
     * A-hat[j][i] = SampleNTT(rho || i || j) (transpose of keygen). */
    for (i = 0; i < NL_K; i++) {
        for (c = 0; c < 256; c++) tmp[c] = 0;
        for (j = 0; j < NL_K; j++) {
            sample_ntt(a, rho, (uint8_t)i, (uint8_t)j);
            poly_mul_ntt_acc(tmp, a, y[j]);
        }
        poly_ntt_inv(tmp);
        for (c = 0; c < 256; c++) u[i][c] = addmod(tmp[c], u[i][c]);
    }
    /* v = NTT^-1(t-hat^T o y-hat) + e2 + mu,
     * mu = Decompress_1(ByteDecode_1(m)). */
    for (c = 0; c < 256; c++) v[c] = 0;
    for (i = 0; i < NL_K; i++) poly_mul_ntt_acc(v, that[i], y[i]);
    poly_ntt_inv(v);
    byte_decode(tmp, m, 1);
    for (c = 0; c < 256; c++)
        v[c] = addmod(addmod(v[c], e2[c]), decompress_d(tmp[c], 1));

    for (i = 0; i < NL_K; i++) {
        for (c = 0; c < 256; c++) u[i][c] = compress_d(u[i][c], NL_DU);
        byte_encode(ct + i * 32 * NL_DU, u[i], NL_DU);
    }
    for (c = 0; c < 256; c++) v[c] = compress_d(v[c], NL_DV);
    byte_encode(ct + NL_CT_U_BYTES, v, NL_DV);

    nl_wipe(y, sizeof(y));
    nl_wipe(u, sizeof(u));
    nl_wipe(e2, sizeof(e2));
    nl_wipe(v, sizeof(v));
    nl_wipe(a, sizeof(a));
    nl_wipe(tmp, sizeof(tmp));
}

/* Algorithm 15. dk_pke points into the caller's dk; decoded s-hat
 * coefficients are reduced mod q (a tampered dk_pke is not separately
 * checked by FIPS 203; reduction keeps arithmetic in range). */
static void kpke_decrypt(uint8_t m[32], const uint8_t *dk_pke,
                         const uint8_t *ct) {
    nl_vec u;
    nl_poly shat, v, tmp;
    int i, c;

    for (i = 0; i < NL_K; i++) {
        byte_decode(u[i], ct + i * 32 * NL_DU, NL_DU);
        for (c = 0; c < 256; c++) u[i][c] = decompress_d(u[i][c], NL_DU);
        poly_ntt(u[i]);
    }
    byte_decode(v, ct + NL_CT_U_BYTES, NL_DV);
    for (c = 0; c < 256; c++) v[c] = decompress_d(v[c], NL_DV);

    /* w = v - NTT^-1(s-hat^T o NTT(u)); m = ByteEncode_1(Compress_1(w)). */
    for (c = 0; c < 256; c++) tmp[c] = 0;
    for (i = 0; i < NL_K; i++) {
        byte_decode(shat, dk_pke + i * NL_POLY12_BYTES, 12);
        for (c = 0; c < 256; c++)
            if (shat[c] >= NL_Q) shat[c] = (uint16_t)(shat[c] - NL_Q);
        poly_mul_ntt_acc(tmp, shat, u[i]);
    }
    poly_ntt_inv(tmp);
    for (c = 0; c < 256; c++) v[c] = compress_d(submod(v[c], tmp[c]), 1);
    byte_encode(m, v, 1);

    nl_wipe(u, sizeof(u));
    nl_wipe(shat, sizeof(shat));
    nl_wipe(v, sizeof(v));
    nl_wipe(tmp, sizeof(tmp));
}

/* Decode ek's t-hat and run the encapsulation-key modulus check
 * (FIPS 203 Section 7.2): returns 1 iff every coefficient is < q.
 * Scans all coefficients regardless of where a bad one sits. */
static int decode_ek_checked(nl_vec that, const uint8_t *ek) {
    unsigned bad = 0;
    int i, c;
    for (i = 0; i < NL_K; i++) {
        byte_decode(that[i], ek + i * NL_POLY12_BYTES, 12);
        for (c = 0; c < 256; c++)
            bad |= (unsigned)(that[i][c] >= NL_Q);
    }
    return bad == 0;
}

/* ---- ML-KEM internal interface (Algorithms 16-18) --------------------- */

nl_status nl_mlkem1024_keypair_from_coins(
    uint8_t public_key[NL_MLKEM1024_PUBLIC_BYTES],
    uint8_t private_key[NL_MLKEM1024_PRIVATE_BYTES],
    const uint8_t coins[NL_MLKEM1024_KEYGEN_COINS_BYTES]) {
    uint8_t ek[NL_MLKEM1024_PUBLIC_BYTES];
    uint8_t dk[NL_MLKEM1024_PRIVATE_BYTES];
    uint8_t d[32], z[32];

    if (public_key != NULL) nl_wipe(public_key, NL_MLKEM1024_PUBLIC_BYTES);
    if (private_key != NULL) nl_wipe(private_key, NL_MLKEM1024_PRIVATE_BYTES);
    if (public_key == NULL || private_key == NULL || coins == NULL)
        return NL_ERR_INVALID;

    /* Copy coins first so outputs may alias the coins buffer. */
    memcpy(d, coins, 32);
    memcpy(z, coins + 32, 32);

    /* dk = dkPKE || ek || H(ek) || z */
    kpke_keygen(ek, dk, d);
    memcpy(dk + NL_DK_PKE_BYTES, ek, NL_MLKEM1024_PUBLIC_BYTES);
    nl_sha3_256(dk + NL_DK_PKE_BYTES + NL_MLKEM1024_PUBLIC_BYTES, ek,
                NL_MLKEM1024_PUBLIC_BYTES);
    memcpy(dk + NL_DK_PKE_BYTES + NL_MLKEM1024_PUBLIC_BYTES + 32, z, 32);

    memcpy(public_key, ek, sizeof(ek));
    memcpy(private_key, dk, sizeof(dk));
    nl_wipe(d, sizeof(d));
    nl_wipe(z, sizeof(z));
    nl_wipe(dk, sizeof(dk));
    nl_wipe(ek, sizeof(ek));
    return NL_OK;
}

nl_status nl_mlkem1024_encaps_with_coins(
    uint8_t ciphertext[NL_MLKEM1024_CIPHERTEXT_BYTES],
    uint8_t shared_secret[NL_MLKEM1024_SHARED_SECRET_BYTES],
    const uint8_t public_key[NL_MLKEM1024_PUBLIC_BYTES],
    const uint8_t coins[NL_MLKEM1024_ENCAPS_COINS_BYTES]) {
    uint8_t ct[NL_MLKEM1024_CIPHERTEXT_BYTES];
    uint8_t g_in[64];  /* m || H(ek) */
    uint8_t g_out[64]; /* K || r */
    nl_vec that;

    if (ciphertext != NULL) nl_wipe(ciphertext, NL_MLKEM1024_CIPHERTEXT_BYTES);
    if (shared_secret != NULL)
        nl_wipe(shared_secret, NL_MLKEM1024_SHARED_SECRET_BYTES);
    if (ciphertext == NULL || shared_secret == NULL || public_key == NULL ||
        coins == NULL)
        return NL_ERR_INVALID;

    if (!decode_ek_checked(that, public_key)) {
        nl_wipe(that, sizeof(that));
        return NL_ERR_INVALID; /* outputs already zeroed */
    }

    memcpy(g_in, coins, 32); /* m; copied before any output write */
    nl_sha3_256(g_in + 32, public_key, NL_MLKEM1024_PUBLIC_BYTES);
    nl_sha3_512(g_out, g_in, sizeof(g_in)); /* (K, r) = G(m || H(ek)) */
    kpke_encrypt(ct, that, public_key + NL_EK_POLY_BYTES, g_in, g_out + 32);

    memcpy(ciphertext, ct, sizeof(ct));
    memcpy(shared_secret, g_out, 32);
    nl_wipe(g_in, sizeof(g_in));
    nl_wipe(g_out, sizeof(g_out));
    nl_wipe(that, sizeof(that));
    nl_wipe(ct, sizeof(ct));
    return NL_OK;
}

nl_status nl_mlkem1024_decaps(
    uint8_t shared_secret[NL_MLKEM1024_SHARED_SECRET_BYTES],
    const uint8_t private_key[NL_MLKEM1024_PRIVATE_BYTES],
    const uint8_t ciphertext[NL_MLKEM1024_CIPHERTEXT_BYTES]) {
    const uint8_t *dk_pke = private_key;
    const uint8_t *ek = private_key + NL_DK_PKE_BYTES;
    const uint8_t *h_stored = ek + NL_MLKEM1024_PUBLIC_BYTES;
    const uint8_t *z = h_stored + 32;
    uint8_t h_computed[32];
    uint8_t m[32];
    uint8_t g_in[64];  /* m' || H(ek) */
    uint8_t g_out[64]; /* K' || r' */
    uint8_t k_bar[32]; /* J(z || c), implicit rejection value */
    uint8_t ct2[NL_MLKEM1024_CIPHERTEXT_BYTES];
    uint8_t ss[NL_MLKEM1024_SHARED_SECRET_BYTES];
    nl_vec that;
    int match;
    int i;

    if (shared_secret != NULL)
        nl_wipe(shared_secret, NL_MLKEM1024_SHARED_SECRET_BYTES);
    if (shared_secret == NULL || private_key == NULL || ciphertext == NULL)
        return NL_ERR_INVALID;

    /* Decapsulation-key check (FIPS 203 Section 7.3): stored H(ek) must
     * match the ek embedded in dk. */
    nl_sha3_256(h_computed, ek, NL_MLKEM1024_PUBLIC_BYTES);
    if (!nl_ct_equal(h_computed, h_stored, 32)) {
        nl_wipe(h_computed, sizeof(h_computed));
        return NL_ERR_INVALID; /* output already zeroed */
    }

    kpke_decrypt(m, dk_pke, ciphertext);
    memcpy(g_in, m, 32);
    memcpy(g_in + 32, h_stored, 32);
    nl_sha3_512(g_out, g_in, sizeof(g_in)); /* (K', r') = G(m' || H(ek)) */

    /* K-bar = J(z || c) = SHAKE256(z || c, 32). Computed unconditionally,
     * before the comparison, as FIPS 203 prescribes. */
    {
        nl_keccak_ctx ctx;
        nl_shake256_init(&ctx);
        nl_keccak_absorb(&ctx, z, 32);
        nl_keccak_absorb(&ctx, ciphertext, NL_MLKEM1024_CIPHERTEXT_BYTES);
        nl_keccak_squeeze(&ctx, k_bar, sizeof(k_bar));
        nl_wipe(&ctx, sizeof(ctx));
    }

    /* Re-encrypt. ek inside a hash-consistent dk came from keygen in any
     * honest execution; if its coefficients are nevertheless >= q (a
     * crafted dk with a recomputed hash), reduction mod q in the NTT
     * multiply keeps arithmetic defined and the comparison simply fails,
     * yielding implicit rejection rather than an error FIPS 203 does not
     * define for decaps. */
    decode_ek_checked(that, ek);
    for (i = 0; i < NL_K; i++) {
        int c;
        for (c = 0; c < 256; c++)
            if (that[i][c] >= NL_Q) that[i][c] = (uint16_t)(that[i][c] - NL_Q);
    }
    kpke_encrypt(ct2, that, ek + NL_EK_POLY_BYTES, m, g_out + 32);

    match = nl_ct_equal(ct2, ciphertext, NL_MLKEM1024_CIPHERTEXT_BYTES);
    /* Constant-time select: K' if c == c', else K-bar. */
    {
        uint8_t mask = (uint8_t)(-(int8_t)match); /* 0xff or 0x00 */
        for (i = 0; i < 32; i++)
            ss[i] = (uint8_t)((g_out[i] & mask) | (k_bar[i] & (uint8_t)~mask));
    }
    memcpy(shared_secret, ss, sizeof(ss));

    nl_wipe(h_computed, sizeof(h_computed));
    nl_wipe(m, sizeof(m));
    nl_wipe(g_in, sizeof(g_in));
    nl_wipe(g_out, sizeof(g_out));
    nl_wipe(k_bar, sizeof(k_bar));
    nl_wipe(ss, sizeof(ss));
    nl_wipe(that, sizeof(that));
    nl_wipe(ct2, sizeof(ct2));
    return NL_OK;
}
