/* Kalyna-512/512 + KGCM for Nexus Desktop Lite (see crypto.h contract).
 *
 * Written for this project in C11 from the DSTU 7624 construction as used
 * by Bouncy Castle's DSTU7624Engine(512) + KGCMBlockCipher + KCTRBlockCipher
 * (bcgit/bc-java, main branch, core/src/main/java/org/bouncycastle/crypto/
 * {engines/DSTU7624Engine.java, modes/KGCMBlockCipher.java,
 * modes/KCTRBlockCipher.java, modes/kgcm/KGCMUtil_512.java}), because byte
 * compatibility with the Android/Kotlin side is the whole point. The
 * algorithm structure (18 rounds, key schedule, KCTR counter derivation,
 * GHASH-512 with the length block folded in before a final block-cipher
 * call) follows that reference; the C code itself is an independent
 * implementation, not a line-by-line translation.
 *
 * The four 8-bit S-boxes below are constants of the DSTU 7624 standard,
 * reproduced from DSTU7624Engine.java. Only the forward S-boxes are needed:
 * KGCM/KCTR use the block cipher in the encrypt direction only (CTR
 * keystream, GHASH key H = E_K(0), tag = E_K(...)), so no inverse S-box,
 * inverse ShiftRows or inverse MixColumns is compiled in.
 *
 * Bouncy Castle licence (MIT), covering the reproduced constants:
 *   MIT License (https://opensource.org/licenses/MIT)
 *   Copyright (c) 2000-2026 The Legion of the Bouncy Castle Inc.
 *   (https://www.bouncycastle.org).
 *   Permission is hereby granted, free of charge, to any person obtaining
 *   a copy of this software and associated documentation files (the
 *   "Software"), to deal in the Software without restriction, including
 *   without limitation the rights to use, copy, modify, merge, publish,
 *   distribute, sub license, and/or sell copies of the Software, and to
 *   permit persons to whom the Software is furnished to do so, subject to
 *   the following conditions: The above copyright notice and this
 *   permission notice shall be included in all copies or substantial
 *   portions of the Software.
 *   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 *   EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 *   MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 *   IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 *   CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 *   TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 *   SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 * The rest of this file is CC0-1.0, like the surrounding project.
 *
 * Construction summary (all multi-byte words little-endian):
 *  - Block cipher: state is 8 columns x 8 rows; word i is column i, byte j
 *    of a word is row j. Round = SubBytes (row r uses S-box r mod 4),
 *    ShiftRows (row r rotated right by r columns), MixColumns (MDS
 *    circulant (01 01 05 01 08 06 07 04) over GF(2^8)/0x11d per column).
 *    E_K: add RK0, 18 rounds with XOR of RK1..RK17 between them, add RK18
 *    (additions are mod 2^64 per word).
 *  - Key schedule (512-bit key = block size): a temporary key KT is made
 *    from the state (17,0,...,0) by add-key / round / xor-key / round /
 *    add-key / round. Even round keys RK0,RK2,...,RK18 repeat
 *    add-(KT+tmv) / round / xor-(KT+tmv) / round / add-(KT+tmv) over the
 *    key words rotated left by one word each step, with
 *    tmv = 0x0001000100010001 << (round/2). Odd round keys are the previous
 *    even key rotated left by 19 bytes as a flat 64-byte string.
 *  - KCTR: counter block starts at E_K(nonce); before each block it is
 *    incremented as a little-endian 512-bit integer (byte 0 first), and
 *    the keystream block is E_K(counter). Note this is not nonce||counter.
 *  - KGCM tag: H = E_K(0^64); GHASH over AAD blocks then ciphertext blocks
 *    in GF(2^512) with polynomial x^512 + x^8 + x^5 + x^2 + 1 (little-
 *    endian bit order); then the accumulator is XORed with
 *    (aad_bits) in word 0 and (ciphertext_bits) in word 4 -- no further
 *    GHASH multiplication -- and the tag is E_K of that block.
 *  - Framing (Nexus): BE32(plaintext_len) || plaintext || zero padding to
 *    a 64-byte multiple; AAD length a multiple of 64; plaintext <= 16 MiB;
 *    output is ciphertext || 64-byte tag. The key is single-use.
 *
 * Properties: no allocation, no globals, fixed-size stack buffers only
 * (context ~2.3 KiB), plaintext/ciphertext processed one 64-byte block at
 * a time directly into/out of the caller's buffer, secrets wiped before
 * return, tag compared in constant time, and on authentication failure
 * the output area is zeroed and NL_ERR_AUTH returned. S-box and GHASH
 * table lookups are indexed by secret data, so this is not constant-time
 * against cache timing (same caveat as table-based Bouncy Castle).
 */
#include "nexus_lite/crypto.h"

#include <string.h>

#define KALYNA_ROUNDS 18
#define KALYNA_WORDS 8

typedef struct {
    uint64_t rk[KALYNA_ROUNDS + 1][KALYNA_WORDS];
    uint64_t htab[16][KALYNA_WORDS]; /* GHASH: htab[i] = i(x) * H */
} kalyna_ctx;

/* DSTU 7624 S-boxes (see provenance/licence note above). */
static const uint8_t kalyna_sbox[4][256] = {
    {
    0xa8, 0x43, 0x5f, 0x06, 0x6b, 0x75, 0x6c, 0x59, 0x71, 0xdf, 0x87, 0x95, 0x17, 0xf0, 0xd8, 0x09,
    0x6d, 0xf3, 0x1d, 0xcb, 0xc9, 0x4d, 0x2c, 0xaf, 0x79, 0xe0, 0x97, 0xfd, 0x6f, 0x4b, 0x45, 0x39,
    0x3e, 0xdd, 0xa3, 0x4f, 0xb4, 0xb6, 0x9a, 0x0e, 0x1f, 0xbf, 0x15, 0xe1, 0x49, 0xd2, 0x93, 0xc6,
    0x92, 0x72, 0x9e, 0x61, 0xd1, 0x63, 0xfa, 0xee, 0xf4, 0x19, 0xd5, 0xad, 0x58, 0xa4, 0xbb, 0xa1,
    0xdc, 0xf2, 0x83, 0x37, 0x42, 0xe4, 0x7a, 0x32, 0x9c, 0xcc, 0xab, 0x4a, 0x8f, 0x6e, 0x04, 0x27,
    0x2e, 0xe7, 0xe2, 0x5a, 0x96, 0x16, 0x23, 0x2b, 0xc2, 0x65, 0x66, 0x0f, 0xbc, 0xa9, 0x47, 0x41,
    0x34, 0x48, 0xfc, 0xb7, 0x6a, 0x88, 0xa5, 0x53, 0x86, 0xf9, 0x5b, 0xdb, 0x38, 0x7b, 0xc3, 0x1e,
    0x22, 0x33, 0x24, 0x28, 0x36, 0xc7, 0xb2, 0x3b, 0x8e, 0x77, 0xba, 0xf5, 0x14, 0x9f, 0x08, 0x55,
    0x9b, 0x4c, 0xfe, 0x60, 0x5c, 0xda, 0x18, 0x46, 0xcd, 0x7d, 0x21, 0xb0, 0x3f, 0x1b, 0x89, 0xff,
    0xeb, 0x84, 0x69, 0x3a, 0x9d, 0xd7, 0xd3, 0x70, 0x67, 0x40, 0xb5, 0xde, 0x5d, 0x30, 0x91, 0xb1,
    0x78, 0x11, 0x01, 0xe5, 0x00, 0x68, 0x98, 0xa0, 0xc5, 0x02, 0xa6, 0x74, 0x2d, 0x0b, 0xa2, 0x76,
    0xb3, 0xbe, 0xce, 0xbd, 0xae, 0xe9, 0x8a, 0x31, 0x1c, 0xec, 0xf1, 0x99, 0x94, 0xaa, 0xf6, 0x26,
    0x2f, 0xef, 0xe8, 0x8c, 0x35, 0x03, 0xd4, 0x7f, 0xfb, 0x05, 0xc1, 0x5e, 0x90, 0x20, 0x3d, 0x82,
    0xf7, 0xea, 0x0a, 0x0d, 0x7e, 0xf8, 0x50, 0x1a, 0xc4, 0x07, 0x57, 0xb8, 0x3c, 0x62, 0xe3, 0xc8,
    0xac, 0x52, 0x64, 0x10, 0xd0, 0xd9, 0x13, 0x0c, 0x12, 0x29, 0x51, 0xb9, 0xcf, 0xd6, 0x73, 0x8d,
    0x81, 0x54, 0xc0, 0xed, 0x4e, 0x44, 0xa7, 0x2a, 0x85, 0x25, 0xe6, 0xca, 0x7c, 0x8b, 0x56, 0x80
    },
    {
    0xce, 0xbb, 0xeb, 0x92, 0xea, 0xcb, 0x13, 0xc1, 0xe9, 0x3a, 0xd6, 0xb2, 0xd2, 0x90, 0x17, 0xf8,
    0x42, 0x15, 0x56, 0xb4, 0x65, 0x1c, 0x88, 0x43, 0xc5, 0x5c, 0x36, 0xba, 0xf5, 0x57, 0x67, 0x8d,
    0x31, 0xf6, 0x64, 0x58, 0x9e, 0xf4, 0x22, 0xaa, 0x75, 0x0f, 0x02, 0xb1, 0xdf, 0x6d, 0x73, 0x4d,
    0x7c, 0x26, 0x2e, 0xf7, 0x08, 0x5d, 0x44, 0x3e, 0x9f, 0x14, 0xc8, 0xae, 0x54, 0x10, 0xd8, 0xbc,
    0x1a, 0x6b, 0x69, 0xf3, 0xbd, 0x33, 0xab, 0xfa, 0xd1, 0x9b, 0x68, 0x4e, 0x16, 0x95, 0x91, 0xee,
    0x4c, 0x63, 0x8e, 0x5b, 0xcc, 0x3c, 0x19, 0xa1, 0x81, 0x49, 0x7b, 0xd9, 0x6f, 0x37, 0x60, 0xca,
    0xe7, 0x2b, 0x48, 0xfd, 0x96, 0x45, 0xfc, 0x41, 0x12, 0x0d, 0x79, 0xe5, 0x89, 0x8c, 0xe3, 0x20,
    0x30, 0xdc, 0xb7, 0x6c, 0x4a, 0xb5, 0x3f, 0x97, 0xd4, 0x62, 0x2d, 0x06, 0xa4, 0xa5, 0x83, 0x5f,
    0x2a, 0xda, 0xc9, 0x00, 0x7e, 0xa2, 0x55, 0xbf, 0x11, 0xd5, 0x9c, 0xcf, 0x0e, 0x0a, 0x3d, 0x51,
    0x7d, 0x93, 0x1b, 0xfe, 0xc4, 0x47, 0x09, 0x86, 0x0b, 0x8f, 0x9d, 0x6a, 0x07, 0xb9, 0xb0, 0x98,
    0x18, 0x32, 0x71, 0x4b, 0xef, 0x3b, 0x70, 0xa0, 0xe4, 0x40, 0xff, 0xc3, 0xa9, 0xe6, 0x78, 0xf9,
    0x8b, 0x46, 0x80, 0x1e, 0x38, 0xe1, 0xb8, 0xa8, 0xe0, 0x0c, 0x23, 0x76, 0x1d, 0x25, 0x24, 0x05,
    0xf1, 0x6e, 0x94, 0x28, 0x9a, 0x84, 0xe8, 0xa3, 0x4f, 0x77, 0xd3, 0x85, 0xe2, 0x52, 0xf2, 0x82,
    0x50, 0x7a, 0x2f, 0x74, 0x53, 0xb3, 0x61, 0xaf, 0x39, 0x35, 0xde, 0xcd, 0x1f, 0x99, 0xac, 0xad,
    0x72, 0x2c, 0xdd, 0xd0, 0x87, 0xbe, 0x5e, 0xa6, 0xec, 0x04, 0xc6, 0x03, 0x34, 0xfb, 0xdb, 0x59,
    0xb6, 0xc2, 0x01, 0xf0, 0x5a, 0xed, 0xa7, 0x66, 0x21, 0x7f, 0x8a, 0x27, 0xc7, 0xc0, 0x29, 0xd7
    },
    {
    0x93, 0xd9, 0x9a, 0xb5, 0x98, 0x22, 0x45, 0xfc, 0xba, 0x6a, 0xdf, 0x02, 0x9f, 0xdc, 0x51, 0x59,
    0x4a, 0x17, 0x2b, 0xc2, 0x94, 0xf4, 0xbb, 0xa3, 0x62, 0xe4, 0x71, 0xd4, 0xcd, 0x70, 0x16, 0xe1,
    0x49, 0x3c, 0xc0, 0xd8, 0x5c, 0x9b, 0xad, 0x85, 0x53, 0xa1, 0x7a, 0xc8, 0x2d, 0xe0, 0xd1, 0x72,
    0xa6, 0x2c, 0xc4, 0xe3, 0x76, 0x78, 0xb7, 0xb4, 0x09, 0x3b, 0x0e, 0x41, 0x4c, 0xde, 0xb2, 0x90,
    0x25, 0xa5, 0xd7, 0x03, 0x11, 0x00, 0xc3, 0x2e, 0x92, 0xef, 0x4e, 0x12, 0x9d, 0x7d, 0xcb, 0x35,
    0x10, 0xd5, 0x4f, 0x9e, 0x4d, 0xa9, 0x55, 0xc6, 0xd0, 0x7b, 0x18, 0x97, 0xd3, 0x36, 0xe6, 0x48,
    0x56, 0x81, 0x8f, 0x77, 0xcc, 0x9c, 0xb9, 0xe2, 0xac, 0xb8, 0x2f, 0x15, 0xa4, 0x7c, 0xda, 0x38,
    0x1e, 0x0b, 0x05, 0xd6, 0x14, 0x6e, 0x6c, 0x7e, 0x66, 0xfd, 0xb1, 0xe5, 0x60, 0xaf, 0x5e, 0x33,
    0x87, 0xc9, 0xf0, 0x5d, 0x6d, 0x3f, 0x88, 0x8d, 0xc7, 0xf7, 0x1d, 0xe9, 0xec, 0xed, 0x80, 0x29,
    0x27, 0xcf, 0x99, 0xa8, 0x50, 0x0f, 0x37, 0x24, 0x28, 0x30, 0x95, 0xd2, 0x3e, 0x5b, 0x40, 0x83,
    0xb3, 0x69, 0x57, 0x1f, 0x07, 0x1c, 0x8a, 0xbc, 0x20, 0xeb, 0xce, 0x8e, 0xab, 0xee, 0x31, 0xa2,
    0x73, 0xf9, 0xca, 0x3a, 0x1a, 0xfb, 0x0d, 0xc1, 0xfe, 0xfa, 0xf2, 0x6f, 0xbd, 0x96, 0xdd, 0x43,
    0x52, 0xb6, 0x08, 0xf3, 0xae, 0xbe, 0x19, 0x89, 0x32, 0x26, 0xb0, 0xea, 0x4b, 0x64, 0x84, 0x82,
    0x6b, 0xf5, 0x79, 0xbf, 0x01, 0x5f, 0x75, 0x63, 0x1b, 0x23, 0x3d, 0x68, 0x2a, 0x65, 0xe8, 0x91,
    0xf6, 0xff, 0x13, 0x58, 0xf1, 0x47, 0x0a, 0x7f, 0xc5, 0xa7, 0xe7, 0x61, 0x5a, 0x06, 0x46, 0x44,
    0x42, 0x04, 0xa0, 0xdb, 0x39, 0x86, 0x54, 0xaa, 0x8c, 0x34, 0x21, 0x8b, 0xf8, 0x0c, 0x74, 0x67
    },
    {
    0x68, 0x8d, 0xca, 0x4d, 0x73, 0x4b, 0x4e, 0x2a, 0xd4, 0x52, 0x26, 0xb3, 0x54, 0x1e, 0x19, 0x1f,
    0x22, 0x03, 0x46, 0x3d, 0x2d, 0x4a, 0x53, 0x83, 0x13, 0x8a, 0xb7, 0xd5, 0x25, 0x79, 0xf5, 0xbd,
    0x58, 0x2f, 0x0d, 0x02, 0xed, 0x51, 0x9e, 0x11, 0xf2, 0x3e, 0x55, 0x5e, 0xd1, 0x16, 0x3c, 0x66,
    0x70, 0x5d, 0xf3, 0x45, 0x40, 0xcc, 0xe8, 0x94, 0x56, 0x08, 0xce, 0x1a, 0x3a, 0xd2, 0xe1, 0xdf,
    0xb5, 0x38, 0x6e, 0x0e, 0xe5, 0xf4, 0xf9, 0x86, 0xe9, 0x4f, 0xd6, 0x85, 0x23, 0xcf, 0x32, 0x99,
    0x31, 0x14, 0xae, 0xee, 0xc8, 0x48, 0xd3, 0x30, 0xa1, 0x92, 0x41, 0xb1, 0x18, 0xc4, 0x2c, 0x71,
    0x72, 0x44, 0x15, 0xfd, 0x37, 0xbe, 0x5f, 0xaa, 0x9b, 0x88, 0xd8, 0xab, 0x89, 0x9c, 0xfa, 0x60,
    0xea, 0xbc, 0x62, 0x0c, 0x24, 0xa6, 0xa8, 0xec, 0x67, 0x20, 0xdb, 0x7c, 0x28, 0xdd, 0xac, 0x5b,
    0x34, 0x7e, 0x10, 0xf1, 0x7b, 0x8f, 0x63, 0xa0, 0x05, 0x9a, 0x43, 0x77, 0x21, 0xbf, 0x27, 0x09,
    0xc3, 0x9f, 0xb6, 0xd7, 0x29, 0xc2, 0xeb, 0xc0, 0xa4, 0x8b, 0x8c, 0x1d, 0xfb, 0xff, 0xc1, 0xb2,
    0x97, 0x2e, 0xf8, 0x65, 0xf6, 0x75, 0x07, 0x04, 0x49, 0x33, 0xe4, 0xd9, 0xb9, 0xd0, 0x42, 0xc7,
    0x6c, 0x90, 0x00, 0x8e, 0x6f, 0x50, 0x01, 0xc5, 0xda, 0x47, 0x3f, 0xcd, 0x69, 0xa2, 0xe2, 0x7a,
    0xa7, 0xc6, 0x93, 0x0f, 0x0a, 0x06, 0xe6, 0x2b, 0x96, 0xa3, 0x1c, 0xaf, 0x6a, 0x12, 0x84, 0x39,
    0xe7, 0xb0, 0x82, 0xf7, 0xfe, 0x9d, 0x87, 0x5c, 0x81, 0x35, 0xde, 0xb4, 0xa5, 0xfc, 0x80, 0xef,
    0xcb, 0xbb, 0x6b, 0x76, 0xba, 0x5a, 0x7d, 0x78, 0x0b, 0x95, 0xe3, 0xad, 0x74, 0x98, 0x3b, 0x36,
    0x64, 0x6d, 0xdc, 0xf0, 0x59, 0xa9, 0x4c, 0x17, 0x7f, 0x91, 0xb8, 0xc9, 0x57, 0x1b, 0xe0, 0x61
    }
};

static uint64_t load64_le(const uint8_t *p)
{
    uint64_t v = 0;
    int i;
    for (i = 7; i >= 0; i--) v = (v << 8) | (uint64_t)p[i];
    return v;
}

static void store64_le(uint8_t *p, uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++) {
        p[i] = (uint8_t)v;
        v >>= 8;
    }
}

static void load_block(uint64_t w[KALYNA_WORDS], const uint8_t *in)
{
    int i;
    for (i = 0; i < KALYNA_WORDS; i++) w[i] = load64_le(in + 8 * i);
}

static void store_block(uint8_t *out, const uint64_t w[KALYNA_WORDS])
{
    int i;
    for (i = 0; i < KALYNA_WORDS; i++) store64_le(out + 8 * i, w[i]);
}

/* ---- one round: SubBytes, ShiftRows, MixColumns ---------------------- */

static void sub_bytes(uint64_t w[KALYNA_WORDS])
{
    int i, j;
    for (i = 0; i < KALYNA_WORDS; i++) {
        uint64_t u = w[i], v = 0;
        for (j = 0; j < 8; j++)
            v |= (uint64_t)kalyna_sbox[j & 3][(u >> (8 * j)) & 0xffu] << (8 * j);
        w[i] = v;
    }
}

/* Swap the masked byte lanes of two columns. The three stages below are a
 * swap network for the row rotation dest[col][row] = src[col-row][row]:
 * stage 1 exchanges row groups between columns 4 apart, stage 2 between
 * columns 2 apart, stage 3 between adjacent columns; the masks select,
 * per column pair, the rows whose destination column flips at that stage. */
static void swap_masked(uint64_t *a, uint64_t *b, uint64_t mask)
{
    uint64_t d = (*a ^ *b) & mask;
    *a ^= d;
    *b ^= d;
}

static void shift_rows(uint64_t w[KALYNA_WORDS])
{
    swap_masked(&w[0], &w[4], UINT64_C(0xffffffff00000000));
    swap_masked(&w[1], &w[5], UINT64_C(0x00ffffffff000000));
    swap_masked(&w[2], &w[6], UINT64_C(0x0000ffffffff0000));
    swap_masked(&w[3], &w[7], UINT64_C(0x000000ffffffff00));
    swap_masked(&w[0], &w[2], UINT64_C(0xffff0000ffff0000));
    swap_masked(&w[1], &w[3], UINT64_C(0x00ffff0000ffff00));
    swap_masked(&w[4], &w[6], UINT64_C(0xffff0000ffff0000));
    swap_masked(&w[5], &w[7], UINT64_C(0x00ffff0000ffff00));
    swap_masked(&w[0], &w[1], UINT64_C(0xff00ff00ff00ff00));
    swap_masked(&w[2], &w[3], UINT64_C(0xff00ff00ff00ff00));
    swap_masked(&w[4], &w[5], UINT64_C(0xff00ff00ff00ff00));
    swap_masked(&w[6], &w[7], UINT64_C(0xff00ff00ff00ff00));
}

/* Multiply all 8 bytes of a column by x in GF(2^8) mod x^8+x^4+x^3+x^2+1. */
static uint64_t mul_x_bytes(uint64_t v)
{
    return ((v & UINT64_C(0x7f7f7f7f7f7f7f7f)) << 1) ^
           (((v & UINT64_C(0x8080808080808080)) >> 7) * UINT64_C(0x1d));
}

static uint64_t rotr64(uint64_t v, int n)
{
    return (v >> n) | (v << (64 - n));
}

/* MDS circulant (01,01,05,01,08,06,07,04): output byte j is
 * sum_k coef[k] * v[(j+k) mod 8]. With x1 = 2*v, x2 = 4*v, x3 = 8*v
 * (byte-parallel), the per-coefficient products are
 * m = (v, v, v^x2, v, x3, x1^x2, v^x1^x2, x2), and rotating m[k] right by
 * k bytes brings the byte needed at each output position into place. */
static uint64_t mix_column(uint64_t v)
{
    uint64_t x1 = mul_x_bytes(v);
    uint64_t x2 = mul_x_bytes(x1);
    uint64_t x3 = mul_x_bytes(x2);
    return v ^ rotr64(v, 8) ^ rotr64(v ^ x2, 16) ^ rotr64(v, 24) ^
           rotr64(x3, 32) ^ rotr64(x1 ^ x2, 40) ^ rotr64(v ^ x1 ^ x2, 48) ^
           rotr64(x2, 56);
}

static void round_transform(uint64_t w[KALYNA_WORDS])
{
    int i;
    sub_bytes(w);
    shift_rows(w);
    for (i = 0; i < KALYNA_WORDS; i++) w[i] = mix_column(w[i]);
}

/* ---- key schedule and block encryption -------------------------------- */

static void add_words(uint64_t w[KALYNA_WORDS], const uint64_t k[KALYNA_WORDS])
{
    int i;
    for (i = 0; i < KALYNA_WORDS; i++) w[i] += k[i];
}

static void xor_words(uint64_t w[KALYNA_WORDS], const uint64_t k[KALYNA_WORDS])
{
    int i;
    for (i = 0; i < KALYNA_WORDS; i++) w[i] ^= k[i];
}

static void key_schedule(kalyna_ctx *ctx, const uint8_t key[NL_KALYNA_KEY_BYTES])
{
    uint64_t kw[KALYNA_WORDS], kt[KALYNA_WORDS], st[KALYNA_WORDS];
    uint64_t init[KALYNA_WORDS], trk[KALYNA_WORDS];
    uint64_t tmv = UINT64_C(0x0001000100010001);
    int i, round;

    load_block(kw, key);

    /* Temporary key KT from the constant state (words+words+1, 0, ..., 0);
     * key and block are both 512 bits, so both halves of the schedule use
     * the same key words. */
    for (i = 0; i < KALYNA_WORDS; i++) st[i] = 0;
    st[0] = KALYNA_WORDS + KALYNA_WORDS + 1;
    add_words(st, kw);
    round_transform(st);
    xor_words(st, kw);
    round_transform(st);
    add_words(st, kw);
    round_transform(st);
    for (i = 0; i < KALYNA_WORDS; i++) kt[i] = st[i];

    /* Even round keys. */
    for (i = 0; i < KALYNA_WORDS; i++) init[i] = kw[i];
    for (round = 0; round <= KALYNA_ROUNDS; round += 2) {
        uint64_t first;
        for (i = 0; i < KALYNA_WORDS; i++) trk[i] = kt[i] + tmv;
        for (i = 0; i < KALYNA_WORDS; i++) st[i] = init[i] + trk[i];
        round_transform(st);
        xor_words(st, trk);
        round_transform(st);
        add_words(st, trk);
        for (i = 0; i < KALYNA_WORDS; i++) ctx->rk[round][i] = st[i];
        if (round == KALYNA_ROUNDS) break;
        tmv <<= 1;
        first = init[0];
        for (i = 1; i < KALYNA_WORDS; i++) init[i - 1] = init[i];
        init[KALYNA_WORDS - 1] = first;
    }

    /* Odd round keys: previous even key rotated left by 19 bytes as a flat
     * little-endian byte string, i.e. word i takes bytes 3..7 of word
     * i+2 followed by bytes 0..2 of word i+3 (indices mod 8). */
    for (round = 1; round < KALYNA_ROUNDS; round += 2) {
        for (i = 0; i < KALYNA_WORDS; i++) {
            ctx->rk[round][i] = (ctx->rk[round - 1][(i + 2) & 7] >> 24) |
                                (ctx->rk[round - 1][(i + 3) & 7] << 40);
        }
    }

    nl_wipe(kw, sizeof(kw));
    nl_wipe(kt, sizeof(kt));
    nl_wipe(st, sizeof(st));
    nl_wipe(init, sizeof(init));
    nl_wipe(trk, sizeof(trk));
}

/* Encrypt one block. in and out may alias. */
static void encrypt_block(const kalyna_ctx *ctx, const uint8_t *in, uint8_t *out)
{
    uint64_t st[KALYNA_WORDS];
    int round;
    load_block(st, in);
    add_words(st, ctx->rk[0]);
    for (round = 1; round <= KALYNA_ROUNDS; round++) {
        round_transform(st);
        if (round < KALYNA_ROUNDS) xor_words(st, ctx->rk[round]);
    }
    add_words(st, ctx->rk[KALYNA_ROUNDS]);
    store_block(out, st);
    nl_wipe(st, sizeof(st));
}

/* ---- GHASH-512 --------------------------------------------------------- */
/* Field GF(2^512), polynomial x^512 + x^8 + x^5 + x^2 + 1, elements as
 * little-endian words (bit i of the flat string is the x^i coefficient).
 * Multiplication by H uses a 4-bit window table built per key: 1 KiB of
 * stack, no allocation, and the per-block cost is 128 shift-and-xor steps. */

static void gf_mul_x(uint64_t w[KALYNA_WORDS])
{
    uint64_t carry = w[7] >> 63;
    int i;
    for (i = 7; i > 0; i--) w[i] = (w[i] << 1) | (w[i - 1] >> 63);
    /* x^512 reduces to x^8 + x^5 + x^2 + 1 = 0x125. */
    w[0] = (w[0] << 1) ^ (carry ? UINT64_C(0x125) : 0);
}

static void gf_mul_x4(uint64_t w[KALYNA_WORDS])
{
    uint64_t c = w[7] >> 60;
    int i;
    for (i = 7; i > 0; i--) w[i] = (w[i] << 4) | (w[i - 1] >> 60);
    w[0] = (w[0] << 4) ^ c ^ (c << 2) ^ (c << 5) ^ (c << 8);
}

static void ghash_init(kalyna_ctx *ctx)
{
    uint8_t zero[NL_KALYNA_BLOCK_BYTES];
    uint8_t h[NL_KALYNA_BLOCK_BYTES];
    int i, j;
    memset(zero, 0, sizeof(zero));
    encrypt_block(ctx, zero, h); /* H = E_K(0) */
    for (j = 0; j < KALYNA_WORDS; j++) ctx->htab[0][j] = 0;
    load_block(ctx->htab[1], h);
    for (i = 2; i < 16; i++) {
        if ((i & 1) == 0) {
            for (j = 0; j < KALYNA_WORDS; j++) ctx->htab[i][j] = ctx->htab[i / 2][j];
            gf_mul_x(ctx->htab[i]);
        } else {
            for (j = 0; j < KALYNA_WORDS; j++)
                ctx->htab[i][j] = ctx->htab[i - 1][j] ^ ctx->htab[1][j];
        }
    }
    nl_wipe(h, sizeof(h));
}

/* b = (b xor block) * H, one full 64-byte block. */
static void ghash_block(const kalyna_ctx *ctx, uint64_t b[KALYNA_WORDS],
                        const uint8_t *block)
{
    uint64_t r[KALYNA_WORDS];
    int i, j;
    for (j = 0; j < KALYNA_WORDS; j++) b[j] ^= load64_le(block + 8 * j);
    for (j = 0; j < KALYNA_WORDS; j++) r[j] = 0;
    for (i = 127; i >= 0; i--) {
        unsigned nibble = (unsigned)(b[i >> 4] >> ((i & 15) * 4)) & 0xfu;
        gf_mul_x4(r);
        for (j = 0; j < KALYNA_WORDS; j++) r[j] ^= ctx->htab[nibble][j];
    }
    for (j = 0; j < KALYNA_WORDS; j++) b[j] = r[j];
    nl_wipe(r, sizeof(r));
}

/* Tag over AAD (multiple of 64) and ciphertext (multiple of 64 here; the
 * Nexus framing guarantees both). Lengths are folded in as bit counts in
 * words 0 and 4 with no extra GHASH step, then E_K is applied. */
static void kgcm_tag(const kalyna_ctx *ctx, const uint8_t *aad, size_t aad_len,
                     const uint8_t *ct, size_t ct_len,
                     uint8_t tag[NL_KALYNA_TAG_BYTES])
{
    uint64_t b[KALYNA_WORDS];
    size_t off;
    int j;
    for (j = 0; j < KALYNA_WORDS; j++) b[j] = 0;
    for (off = 0; off < aad_len; off += NL_KALYNA_BLOCK_BYTES)
        ghash_block(ctx, b, aad + off);
    for (off = 0; off < ct_len; off += NL_KALYNA_BLOCK_BYTES)
        ghash_block(ctx, b, ct + off);
    b[0] ^= (uint64_t)aad_len * 8u;
    b[4] ^= (uint64_t)ct_len * 8u;
    store_block(tag, b);
    encrypt_block(ctx, tag, tag);
    nl_wipe(b, sizeof(b));
}

/* ---- KCTR -------------------------------------------------------------- */
/* Counter block starts at E_K(nonce) and is incremented little-endian
 * (byte 0 first, carry propagating) before each keystream block. */

typedef struct {
    uint8_t counter[NL_KALYNA_BLOCK_BYTES];
} kctr_state;

static void kctr_init(const kalyna_ctx *ctx, kctr_state *s,
                      const uint8_t nonce[NL_KALYNA_NONCE_BYTES])
{
    encrypt_block(ctx, nonce, s->counter);
}

/* XOR one full block with the next keystream block. in and out may alias. */
static void kctr_xor_block(const kalyna_ctx *ctx, kctr_state *s,
                           const uint8_t *in, uint8_t *out)
{
    uint8_t ks[NL_KALYNA_BLOCK_BYTES];
    int i;
    for (i = 0; i < NL_KALYNA_BLOCK_BYTES; i++) {
        s->counter[i] = (uint8_t)(s->counter[i] + 1u);
        if (s->counter[i] != 0) break;
    }
    encrypt_block(ctx, s->counter, ks);
    for (i = 0; i < NL_KALYNA_BLOCK_BYTES; i++) out[i] = (uint8_t)(in[i] ^ ks[i]);
    nl_wipe(ks, sizeof(ks));
}

/* ---- public API (contract in crypto.h) --------------------------------- */

size_t nl_kalyna_framed_len(size_t plaintext_len)
{
    size_t minimum;
    if (plaintext_len > NL_KALYNA_MAX_PLAINTEXT_BYTES) return 0;
    minimum = 4 + plaintext_len; /* BE32 length prefix */
    return ((minimum + NL_KALYNA_BLOCK_BYTES - 1) / NL_KALYNA_BLOCK_BYTES) *
           NL_KALYNA_BLOCK_BYTES;
}

static int kalyna_common_valid(const uint8_t *key, const uint8_t *nonce,
                               const uint8_t *aad, size_t aad_len)
{
    if (key == NULL || nonce == NULL) return 0;
    if (aad == NULL && aad_len > 0) return 0;
    if (aad_len % NL_KALYNA_BLOCK_BYTES != 0) return 0;
    return 1;
}

/* nucleo comun de cifrar: el framed ya biene decidido de fuera, o el
 * minimo justo o un bucket mas grande, i aki solo se comprueba k no
 * sea una burrada (multiplo de 64, cabe el plano i no pasa del techo
 * k luego el decrypt acepta, k si no cifrariamos paquetes k ni
 * nosotros podemos abrir) */
static nl_status kalyna_encrypt_framed(uint8_t *out, size_t out_cap, size_t *out_len,
                                       const uint8_t key[NL_KALYNA_KEY_BYTES],
                                       const uint8_t nonce[NL_KALYNA_NONCE_BYTES],
                                       const uint8_t *aad, size_t aad_len,
                                       const uint8_t *plaintext, size_t plaintext_len,
                                       size_t framed)
{
    kalyna_ctx ctx;
    kctr_state ctr;
    uint8_t block[NL_KALYNA_BLOCK_BYTES];
    size_t framed_min = nl_kalyna_framed_len(plaintext_len);
    size_t off;

    if (out_len != NULL) *out_len = 0;
    if (out == NULL || out_len == NULL ||
        !kalyna_common_valid(key, nonce, aad, aad_len) ||
        (plaintext == NULL && plaintext_len > 0) || framed_min == 0 ||
        framed < framed_min || framed % NL_KALYNA_BLOCK_BYTES != 0 ||
        framed > nl_kalyna_framed_len(NL_KALYNA_MAX_PLAINTEXT_BYTES))
        return NL_ERR_INVALID;
    if (out_cap < framed + NL_KALYNA_TAG_BYTES) return NL_ERR_INVALID;

    key_schedule(&ctx, key);
    ghash_init(&ctx);
    kctr_init(&ctx, &ctr, nonce);

    /* Stream the framed plaintext block by block: BE32 length, plaintext,
     * zero padding. Only one block is ever materialised. */
    for (off = 0; off < framed; off += NL_KALYNA_BLOCK_BYTES) {
        size_t i;
        memset(block, 0, sizeof(block));
        if (off == 0) {
            block[0] = (uint8_t)(plaintext_len >> 24);
            block[1] = (uint8_t)(plaintext_len >> 16);
            block[2] = (uint8_t)(plaintext_len >> 8);
            block[3] = (uint8_t)plaintext_len;
        }
        for (i = 0; i < NL_KALYNA_BLOCK_BYTES; i++) {
            size_t pos = off + i;
            if (pos >= 4 && pos - 4 < plaintext_len) block[i] = plaintext[pos - 4];
        }
        kctr_xor_block(&ctx, &ctr, block, out + off);
    }
    kgcm_tag(&ctx, aad, aad_len, out, framed, out + framed);

    nl_wipe(block, sizeof(block));
    nl_wipe(&ctr, sizeof(ctr));
    nl_wipe(&ctx, sizeof(ctx));
    *out_len = framed + NL_KALYNA_TAG_BYTES;
    return NL_OK;
}

nl_status nl_kalyna512_kgcm_encrypt(uint8_t *out, size_t out_cap, size_t *out_len,
                                    const uint8_t key[NL_KALYNA_KEY_BYTES],
                                    const uint8_t nonce[NL_KALYNA_NONCE_BYTES],
                                    const uint8_t *aad, size_t aad_len,
                                    const uint8_t *plaintext, size_t plaintext_len)
{
    /* el de siempre: framed justo pa el plano, ni un bloque de mas */
    return kalyna_encrypt_framed(out, out_cap, out_len, key, nonce,
                                 aad, aad_len, plaintext, plaintext_len,
                                 nl_kalyna_framed_len(plaintext_len));
}

nl_status nl_kalyna512_kgcm_encrypt_bucket(uint8_t *out, size_t out_cap, size_t *out_len,
                                           const uint8_t key[NL_KALYNA_KEY_BYTES],
                                           const uint8_t nonce[NL_KALYNA_NONCE_BYTES],
                                           const uint8_t *aad, size_t aad_len,
                                           const uint8_t *plaintext, size_t plaintext_len,
                                           size_t bucket_bytes)
{
    /* bucket manda como framed entero: len BE32 || plano || ceros
     * asta bucket_bytes. si el bucket no es multiplo de 64 o no cabe
     * el plano se rechaza sin escribir nada, k un bucket a medias
     * seria un paquete k Kotlin no traga */
    if (out_len != NULL) *out_len = 0;
    if (bucket_bytes % NL_KALYNA_BLOCK_BYTES != 0 ||
        bucket_bytes < nl_kalyna_framed_len(plaintext_len) ||
        nl_kalyna_framed_len(plaintext_len) == 0)
        return NL_ERR_INVALID;
    return kalyna_encrypt_framed(out, out_cap, out_len, key, nonce,
                                 aad, aad_len, plaintext, plaintext_len,
                                 bucket_bytes);
}

nl_status nl_kalyna512_kgcm_decrypt(uint8_t *out, size_t out_cap, size_t *out_len,
                                    const uint8_t key[NL_KALYNA_KEY_BYTES],
                                    const uint8_t nonce[NL_KALYNA_NONCE_BYTES],
                                    const uint8_t *aad, size_t aad_len,
                                    const uint8_t *ciphertext_and_tag,
                                    size_t ciphertext_and_tag_len)
{
    kalyna_ctx ctx;
    kctr_state ctr;
    uint8_t block[NL_KALYNA_BLOCK_BYTES];
    uint8_t tag[NL_KALYNA_TAG_BYTES];
    size_t framed, off, plain_len = 0;
    uint8_t pad_or = 0;
    int frame_ok = 1;

    if (out_len != NULL) *out_len = 0;
    if (out == NULL || out_len == NULL ||
        !kalyna_common_valid(key, nonce, aad, aad_len) ||
        ciphertext_and_tag == NULL)
        return NL_ERR_INVALID;
    if (ciphertext_and_tag_len < NL_KALYNA_BLOCK_BYTES + NL_KALYNA_TAG_BYTES)
        return NL_ERR_INVALID;
    framed = ciphertext_and_tag_len - NL_KALYNA_TAG_BYTES;
    if (framed % NL_KALYNA_BLOCK_BYTES != 0) return NL_ERR_INVALID;
    if (framed > nl_kalyna_framed_len(NL_KALYNA_MAX_PLAINTEXT_BYTES))
        return NL_ERR_INVALID;
    if (out_cap < framed - 4) return NL_ERR_INVALID;

    key_schedule(&ctx, key);
    ghash_init(&ctx);

    /* Authenticate before releasing any plaintext. */
    kgcm_tag(&ctx, aad, aad_len, ciphertext_and_tag, framed, tag);
    if (!nl_ct_equal(tag, ciphertext_and_tag + framed, NL_KALYNA_TAG_BYTES)) {
        nl_wipe(tag, sizeof(tag));
        nl_wipe(&ctx, sizeof(ctx));
        nl_wipe(out, framed - 4);
        return NL_ERR_AUTH;
    }
    nl_wipe(tag, sizeof(tag));

    kctr_init(&ctx, &ctr, nonce);
    for (off = 0; off < framed; off += NL_KALYNA_BLOCK_BYTES) {
        size_t i;
        kctr_xor_block(&ctx, &ctr, ciphertext_and_tag + off, block);
        if (off == 0) {
            plain_len = ((size_t)block[0] << 24) | ((size_t)block[1] << 16) |
                        ((size_t)block[2] << 8) | (size_t)block[3];
            /* ojo con esto: el framed ya no tiene k ser el justo pa
             * el plano, puede benir con bucket de Android (512 i
             * demas multiplos de 64) i eso Kotlin lo acepta. lo k si
             * se sigue exigiendo es k el plano quepa en el framed i
             * k todo el reyeno de despues sean ceros, k eso lo mira
             * el pad_or de abajo byte a byte. si plain_len se pasa
             * del maximo framed_len da 0 i tambien cae aki */
            if (nl_kalyna_framed_len(plain_len) == 0 ||
                nl_kalyna_framed_len(plain_len) > framed)
                frame_ok = 0;
        }
        if (!frame_ok) break;
        for (i = 0; i < NL_KALYNA_BLOCK_BYTES; i++) {
            size_t pos = off + i;
            if (pos >= 4 && pos - 4 < plain_len)
                out[pos - 4] = block[i];
            else if (pos >= 4)
                pad_or = (uint8_t)(pad_or | block[i]);
        }
    }
    nl_wipe(block, sizeof(block));
    nl_wipe(&ctr, sizeof(ctr));
    nl_wipe(&ctx, sizeof(ctx));

    if (!frame_ok || pad_or != 0) {
        nl_wipe(out, framed - 4);
        return NL_ERR_AUTH;
    }
    if (plain_len < framed - 4) nl_wipe(out + plain_len, framed - 4 - plain_len);
    *out_len = plain_len;
    return NL_OK;
}
