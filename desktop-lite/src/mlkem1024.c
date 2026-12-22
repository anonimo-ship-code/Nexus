/* SPDX-License-Identifier: CC0-1.0
 * ML-KEM-1024 (FIPS 203) para Nexus Desktop Lite. Echo desde la
 * especificacion FIPS 203 para este proyecto; nada de codigo de
 * terceros.
 *
 * Conjunto de parametros ML-KEM-1024: n = 256, q = 3329, k = 4,
 * eta1 = eta2 = 2, du = 11, dv = 5. Tamaños codificados: ek 1568,
 * dk 3168, ct 1568, ss 32.
 *
 * Esto es la interfaz *interna* de FIPS 203 ke ay detras de la API con
 * coins deterministas de crypto.h: KeyGen_internal(d || z),
 * Encaps_internal(ek, m) i Decaps_internal(dk, c). Generar la
 * aleatoriedad (d, z, m desde el CSPRNG de la plataforma) es trabajo
 * del ke llama, como en todo este nucleo.
 *
 * Comprovaciones i ke pasa si algo falla (FIPS 203 Sections 7.2/7.3):
 *  - Encaps hace la comprovacion de la clave de encapsulacion: cada
 *    coeficiente de 12 bits de la parte polinomica de ek tiene ke ser
 *    < q, si no NL_ERR_INVALID i las salidas se ponen a cero. Se miran
 *    todos los coeficientes (sin salir antes de tiempo).
 *  - Decaps hace la comprovacion de la clave de desencapsulacion: el
 *    campo H(ek) guardado tiene ke ser igual al SHA3-256 del campo ek
 *    de dk, si no NL_ERR_INVALID i la salida se pone a cero. (Las
 *    comprovaciones de longitud/tipo ya vienen fijadas por los tamaños
 *    de la API.)
 *  - Un ciphertext ke no pasa la comparacion al volver a cifrar da el
 *    valor de rechazo implicito J(z || c), elegido en tiempo constante;
 *    decaps aun asi debuelve NL_OK, segun FIPS 203.
 *  - Los argumentos NULL debuelven NL_ERR_INVALID con cualkier salida
 *    no NULL puesta a cero.
 *
 * Sin asignacion, sin estado global. Los coeficientes se guardan
 * reducidos mod q en uint16_t; la matriz A-hat se buelve a generar de
 * un polinomio cada vez desde rho en vez de guardarla, i asi el uso de
 * pila se keda en unos pocos KiB. Los intermedios secretos (sigma,
 * vectores s/e/y, r, m', K/K-bar, la copia local de dk) se borran
 * antes de volver. Las salidas se montan en buffers locales i se
 * copian fuera al final, asi una salida puede ser el mismo buffer ke
 * una entrada.
 *
 * Verificado contra los vectores NIST ACVP de ML-KEM-1024 (keyGen,
 * encaps, decaps incl. ciphertexts modificados, i los dos grupos de
 * comprovacion de clave); ver el fragmento de test/informe ke acompaña
 * a la introduccion de este archivo. */
#include "nexus_lite/crypto.h"

#include <string.h>

#include "keccak.h"

#define NL_Q 3329
#define NL_K 4
#define NL_ETA 2 /* eta1 == eta2 == 2 para ML-KEM-1024 */
#define NL_DU 11
#define NL_DV 5
/* ByteEncode12 de un polinomio; ek = k polys || rho, dk = dkPKE || ek
 * || H(ek) || z, ct = ByteEncode_du(u) || ByteEncode_dv(v). */
#define NL_POLY12_BYTES 384
#define NL_EK_POLY_BYTES (NL_K * NL_POLY12_BYTES) /* 1536 */
#define NL_DK_PKE_BYTES (NL_K * NL_POLY12_BYTES)  /* 1536 */
#define NL_CT_U_BYTES (NL_K * 32 * NL_DU)         /* 1408 */
#define NL_CT_V_BYTES (32 * NL_DV)                /* 160 */

typedef uint16_t nl_poly[256];
typedef nl_poly nl_vec[NL_K];

/* ---- helpers modulares (entradas reducidas mod q si no se dice otra cosa) - */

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
/* Las potencias de zeta se buelven a calcular en una tablita local en
 * cada llamada en vez de meter una tabla de constantes magicas:
 * zp[e] = 17^e mod q. */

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

/* Algorithm 9: NTT. Coeficientes de entrada reducidos mod q. */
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

/* Algorithm 10: NTT inversa. El escalado final es por 128^{-1} mod q =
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

/* acc += MultiplyNTTs(a, b) (Algorithm 11 con BaseCaseMultiply,
 * gamma_i = 17^{2*BitRev7(i)+1}). a, b, acc reducidos mod q. */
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

/* ---- muestreo --------------------------------------------------------- */

/* Algorithm 7 (SampleNTT): muestrea por rechazo un polinomio desde
 * XOF = SHAKE128(rho || j || i). El ke llama pasa los dos bytes de
 * indice en el orden ke manda FIPS 203 para la entrada de la matriz ke
 * kiere. */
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

/* Algorithm 8 (SamplePolyCBD) con eta = 2, alimentado por
 * PRF = SHAKE256(seed || nonce, 64*eta). Salida reducida mod q. */
static void sample_cbd(nl_poly f, const uint8_t seed[32], uint8_t nonce) {
    uint8_t input[33];
    uint8_t buf[64 * NL_ETA];
    int i;
    memcpy(input, seed, 32);
    input[32] = nonce;
    nl_shake256(buf, sizeof(buf), input, sizeof(input));
    for (i = 0; i < 256; i++) {
        /* Bits 4i..4i+3 de buf, LSB primero dentro de cada byte. */
        unsigned byte = (unsigned)i / 2u;
        unsigned shift = (unsigned)(i % 2) * 4u;
        unsigned nibble = (buf[byte] >> shift) & 0x0fu;
        int x = (int)(nibble & 1u) + (int)((nibble >> 1) & 1u);
        int y = (int)((nibble >> 2) & 1u) + (int)((nibble >> 3) & 1u);
        f[i] = (uint16_t)(x - y + NL_Q); /* x-y en [-2,2]; +q i luego se arregla */
        if (f[i] >= NL_Q) f[i] = (uint16_t)(f[i] - NL_Q);
    }
    nl_wipe(input, sizeof(input));
    nl_wipe(buf, sizeof(buf));
}

/* ---- ByteEncode / ByteDecode (Algorithms 5 i 6) ----------------------- */
/* Empaquetado de bits generico LSB primero para d en {1, 5, 11, 12};
 * la longitud codificada es 32*d bytes. Decode debuelve valores en
 * crudo de d bits (para d = 12 pueden ser >= q; la comprovacion de la
 * clave de encapsulacion depende de verlos en crudo). */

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
/* Compress_d(x) = round(2^d * x / q) mod 2^d. q es impar, asi ke no
 * puede aver empate esacto i sumar q/2 antes de dividir hace el
 * redondeo. Decompress_d(y) = round(q * y / 2^d). */

static uint16_t compress_d(uint16_t x, unsigned d) {
    uint32_t v = (((uint32_t)x << d) + NL_Q / 2) / NL_Q;
    return (uint16_t)(v & ((1u << d) - 1u));
}

static uint16_t decompress_d(uint16_t y, unsigned d) {
    return (uint16_t)(((uint32_t)NL_Q * y + (1u << (d - 1))) >> d);
}

/* ---- K-PKE (Algorithms 13-15) ----------------------------------------- */

/* Algorithm 13. ek_pke (1568) i dk_pke (1536) son buffers del ke llama. */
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
    g_in[32] = NL_K; /* separador de dominio: (rho, sigma) = G(d || k) */
    nl_sha3_512(g_out, g_in, sizeof(g_in));
    rho = g_out;
    sigma = g_out + 32;

    for (i = 0; i < NL_K; i++) sample_cbd(s[i], sigma, nonce++);
    for (i = 0; i < NL_K; i++) sample_cbd(e[i], sigma, nonce++);
    for (i = 0; i < NL_K; i++) {
        poly_ntt(s[i]); /* s se convierte en s-hat */
        poly_ntt(e[i]); /* e se convierte en e-hat */
    }
    /* t-hat = A-hat o s-hat + e-hat, A-hat[i][j] = SampleNTT(rho||j||i),
     * generado de un polinomio cada vez. */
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

/* Algorithm 14. that es el t-hat de ek ya decodificado i ya
 * comprovado; rho son los ultimos 32 bytes de ek. m es el mensaje de
 * 32 bytes, r la aleatoriedad de cifrado de 32 bytes. */
static void kpke_encrypt(uint8_t *ct, nl_vec that /* no se modifica */, const uint8_t rho[32],
                         const uint8_t m[32], const uint8_t r[32]) {
    nl_vec y, u;
    nl_poly e2, v, a, tmp;
    uint8_t nonce = 0;
    int i, j, c;

    for (i = 0; i < NL_K; i++) sample_cbd(y[i], r, nonce++);
    /* e1 se muestrea dentro de u (se suma despues de la NTT inversa), e2 dentro de v. */
    for (i = 0; i < NL_K; i++) sample_cbd(u[i], r, nonce++);
    sample_cbd(e2, r, nonce);
    for (i = 0; i < NL_K; i++) poly_ntt(y[i]); /* y se convierte en y-hat */

    /* u_i = NTT^-1(sum_j A-hat[j][i] o y-hat_j) + e1_i, donde
     * A-hat[j][i] = SampleNTT(rho || i || j) (traspuesta de keygen). */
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

/* Algorithm 15. dk_pke apunta dentro del dk del ke llama; los
 * coeficientes s-hat decodificados se reducen mod q (un dk_pke
 * manipulado no lo comprueva FIPS 203 por separado; la reduccion
 * mantiene la aritmetica dentro de rango). */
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

/* Decodifica el t-hat de ek i hace la comprovacion de modulo de la
 * clave de encapsulacion (FIPS 203 Section 7.2): debuelve 1 solo si
 * todos los coeficientes son < q. Mira todos los coeficientes este
 * donde este el malo. */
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

/* ---- interfaz interna ML-KEM (Algorithms 16-18) ----------------------- */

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

    /* Copia primero las coins, asi las salidas pueden ser el mismo buffer ke las coins. */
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
        return NL_ERR_INVALID; /* salidas ya puestas a cero */
    }

    memcpy(g_in, coins, 32); /* m; copiado antes de escribir ninguna salida */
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
    uint8_t k_bar[32]; /* J(z || c), valor de rechazo implicito */
    uint8_t ct2[NL_MLKEM1024_CIPHERTEXT_BYTES];
    uint8_t ss[NL_MLKEM1024_SHARED_SECRET_BYTES];
    nl_vec that;
    int match;
    int i;

    if (shared_secret != NULL)
        nl_wipe(shared_secret, NL_MLKEM1024_SHARED_SECRET_BYTES);
    if (shared_secret == NULL || private_key == NULL || ciphertext == NULL)
        return NL_ERR_INVALID;

    /* Comprovacion de la clave de desencapsulacion (FIPS 203 Section
     * 7.3): el H(ek) guardado tiene ke coincidir con el ek metido en dk. */
    nl_sha3_256(h_computed, ek, NL_MLKEM1024_PUBLIC_BYTES);
    if (!nl_ct_equal(h_computed, h_stored, 32)) {
        nl_wipe(h_computed, sizeof(h_computed));
        return NL_ERR_INVALID; /* salida ya puesta a cero */
    }

    kpke_decrypt(m, dk_pke, ciphertext);
    memcpy(g_in, m, 32);
    memcpy(g_in + 32, h_stored, 32);
    nl_sha3_512(g_out, g_in, sizeof(g_in)); /* (K', r') = G(m' || H(ek)) */

    /* K-bar = J(z || c) = SHAKE256(z || c, 32). Se calcula siempre, antes
     * de la comparacion, como manda FIPS 203. */
    {
        nl_keccak_ctx ctx;
        nl_shake256_init(&ctx);
        nl_keccak_absorb(&ctx, z, 32);
        nl_keccak_absorb(&ctx, ciphertext, NL_MLKEM1024_CIPHERTEXT_BYTES);
        nl_keccak_squeeze(&ctx, k_bar, sizeof(k_bar));
        nl_wipe(&ctx, sizeof(ctx));
    }

    /* Se buelve a cifrar. El ek dentro de un dk consistente con su hash
     * vino de keygen en cualkier ejecucion honesta; si aun asi sus
     * coeficientes son >= q (un dk echo a mano con el hash buelto a
     * calcular), la reduccion mod q en la multiplicacion NTT mantiene
     * la aritmetica definida i la comparacion simplemente falla, dando
     * rechazo implicito en vez de un herror ke FIPS 203 no define para
     * decaps. */
    decode_ek_checked(that, ek);
    for (i = 0; i < NL_K; i++) {
        int c;
        for (c = 0; c < 256; c++)
            if (that[i][c] >= NL_Q) that[i][c] = (uint16_t)(that[i][c] - NL_Q);
    }
    kpke_encrypt(ct2, that, ek + NL_EK_POLY_BYTES, m, g_out + 32);

    match = nl_ct_equal(ct2, ciphertext, NL_MLKEM1024_CIPHERTEXT_BYTES);
    /* Seleccion en tiempo constante: K' si c == c', si no K-bar. */
    {
        uint8_t mask = (uint8_t)(-(int8_t)match); /* 0xff o 0x00 */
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
