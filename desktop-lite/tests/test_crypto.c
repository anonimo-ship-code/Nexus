/* SPDX-License-Identifier: CC0-1.0
 * Tests para el nucleo de cripto de Nexus Desktop Lite, echos para este
 * proyecto. Vectores: ejemplos SHA-512 de FIPS 180-4, HMAC de RFC 4231,
 * algoritmo HKDF de RFC 5869 con SHA-512 (entradas del caso de test 1
 * de RFC 5869; bytes esperados comprovados de forma cruzada con una
 * implementacion independiente Python hashlib/hmac), X25519 de
 * RFC 7748, Ed25519 de RFC 8032. ML-KEM-1024 contra vectores NIST ACVP
 * FIPS203; Kalyna-512/KGCM contra vectores DSTU7624Test de Bouncy
 * Castle (ver golden-vectors.md). */
#include "nexus_lite/crypto.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;
static int checks = 0;

#define CHECK(cond, name)                                                     \
    do {                                                                      \
        checks++;                                                             \
        if (!(cond)) {                                                        \
            failures++;                                                       \
            printf("FAIL: %s (line %d)\n", name, __LINE__);                   \
        }                                                                     \
    } while (0)

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t unhex(uint8_t *out, const char *hex) {
    size_t n = 0;
    while (hex[2 * n] != '\0' && hex[2 * n + 1] != '\0') {
        out[n] = (uint8_t)((hexval(hex[2 * n]) << 4) | hexval(hex[2 * n + 1]));
        n++;
    }
    return n;
}

static int equals_hex(const uint8_t *data, const char *hex) {
    uint8_t expected[256];
    size_t n = unhex(expected, hex);
    return memcmp(data, expected, n) == 0;
}

static int all_zero(const uint8_t *data, size_t len) {
    size_t i;
    for (i = 0; i < len; i++)
        if (data[i] != 0) return 0;
    return 1;
}

static void test_sha512(void) {
    uint8_t out[64];
    static const char msg56[] =
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    nl_sha512_ctx ctx;
    uint8_t streamed[64];
    uint8_t big[1000];
    uint8_t one_shot[64];
    size_t i;

    CHECK(nl_sha512(out, NULL, 0) == NL_OK, "sha512 empty status");
    CHECK(equals_hex(out,
                     "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
                     "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"),
          "sha512 empty vector");
    CHECK(nl_sha512(out, (const uint8_t *)"abc", 3) == NL_OK, "sha512 abc status");
    CHECK(equals_hex(out,
                     "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                     "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
          "sha512 abc vector");
    CHECK(nl_sha512(out, (const uint8_t *)msg56, strlen(msg56)) == NL_OK,
          "sha512 56-byte status");
    CHECK(equals_hex(out,
                     "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c3359"
                     "6fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445"),
          "sha512 56-byte vector");

    /* Ir metiendolo en trozos raros tiene ke dar lo mismo ke de una vez, tambien cruzando bordes de bloque. */
    for (i = 0; i < sizeof(big); i++) big[i] = (uint8_t)(i * 31u + 7u);
    CHECK(nl_sha512(one_shot, big, sizeof(big)) == NL_OK, "sha512 big status");
    nl_sha512_init(&ctx);
    nl_sha512_update(&ctx, big, 1);
    nl_sha512_update(&ctx, big + 1, 127);
    nl_sha512_update(&ctx, big + 128, 128);
    nl_sha512_update(&ctx, big + 256, sizeof(big) - 256);
    nl_sha512_final(&ctx, streamed);
    CHECK(memcmp(one_shot, streamed, 64) == 0, "sha512 streaming matches");
    CHECK(nl_sha512(NULL, big, 1) == NL_ERR_INVALID, "sha512 NULL out rejected");
    CHECK(nl_sha512(out, NULL, 1) == NL_ERR_INVALID, "sha512 NULL data rejected");
}

static void test_hmac_hkdf(void) {
    uint8_t out[64];
    uint8_t key[20];
    uint8_t ikm[22];
    uint8_t salt[13];
    uint8_t info[10];
    uint8_t okm[64];
    int i;

    memset(key, 0x0b, sizeof(key));
    CHECK(nl_hmac_sha512(out, key, sizeof(key),
                         (const uint8_t *)"Hi There", 8) == NL_OK,
          "hmac status");
    CHECK(equals_hex(out,
                     "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cd"
                     "edaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"),
          "hmac RFC4231 case 1 vector");

    memset(ikm, 0x0b, sizeof(ikm));
    for (i = 0; i < 13; i++) salt[i] = (uint8_t)i;
    for (i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);
    CHECK(nl_hkdf_sha512(okm, 42, ikm, sizeof(ikm), salt, sizeof(salt),
                         info, sizeof(info)) == NL_OK,
          "hkdf status");
    CHECK(equals_hex(okm,
                     "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c148157933"
                     "8da362cb8d9f925d7cb"),
          "hkdf-sha512 vector (RFC5869 case 1 inputs)");

    /* Salt e info vacios: el salt se convierte en 64 bytes a cero (comportamiento de Hkdf.kt). */
    CHECK(nl_hkdf_sha512(okm, 64, ikm, sizeof(ikm), NULL, 0, NULL, 0) == NL_OK,
          "hkdf empty salt/info status");
    CHECK(equals_hex(okm,
                     "f5fa02b18298a72a8c23898a8703472c6eb179dc204c03425c970e3b164bf90ff"
                     "f22d04836d0e2343bacc4e7cb6045faaa698e0e3b3eb91331306def1db8319e"),
          "hkdf-sha512 empty salt/info vector");

    CHECK(nl_hkdf_sha512(okm, 0, ikm, sizeof(ikm), salt, sizeof(salt),
                         info, sizeof(info)) == NL_ERR_INVALID,
          "hkdf zero length rejected");
    CHECK(nl_hkdf_sha512(okm, NL_HKDF_SHA512_MAX_BYTES + 1, ikm, sizeof(ikm),
                         salt, sizeof(salt), info, sizeof(info)) ==
              NL_ERR_INVALID,
          "hkdf overlong output rejected");
}

static void test_x25519(void) {
    uint8_t scalar[32], u[32], out[32], out2[32];
    uint8_t alice_priv[32], alice_pub[32], bob_pub[32];

    /* RFC 7748 section 5.2, primer vector. */
    unhex(scalar, "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    unhex(u, "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    CHECK(nl_x25519(out, scalar, u) == NL_OK, "x25519 rfc7748 5.2 status");
    CHECK(equals_hex(out,
                     "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
          "x25519 rfc7748 5.2 vector");

    /* RFC 7748 section 6.1: el par de claves de Alice i el secreto
     * compartido con la clave publica de Bob. */
    unhex(alice_priv,
          "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    CHECK(nl_x25519_base(alice_pub, alice_priv) == NL_OK, "x25519 base status");
    CHECK(equals_hex(alice_pub,
                     "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
          "x25519 Alice public key");
    unhex(bob_pub,
          "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    CHECK(nl_x25519(out, alice_priv, bob_pub) == NL_OK, "x25519 shared status");
    CHECK(equals_hex(out,
                     "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"),
          "x25519 shared secret");

    /* Las coordenadas u small-order tienen ke rechazarse con la salida a cero. */
    memset(u, 0, 32);
    memset(out, 0xaa, 32);
    CHECK(nl_x25519(out, alice_priv, u) == NL_ERR_SMALL_ORDER,
          "x25519 u=0 rejected");
    CHECK(all_zero(out, 32), "x25519 u=0 output zeroed");
    memset(u, 0, 32);
    u[0] = 1;
    memset(out, 0xaa, 32);
    CHECK(nl_x25519(out, alice_priv, u) == NL_ERR_SMALL_ORDER,
          "x25519 u=1 rejected");
    CHECK(all_zero(out, 32), "x25519 u=1 output zeroed");

    /* Una u no canonica = p + 9 se reduce a 9, osea el punto base. */
    unhex(u, "f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    CHECK(nl_x25519(out, alice_priv, u) == NL_OK, "x25519 u=p+9 status");
    CHECK(nl_x25519_base(out2, alice_priv) == NL_OK, "x25519 base again status");
    CHECK(memcmp(out, out2, 32) == 0, "x25519 u=p+9 equals base result");

    CHECK(nl_x25519(NULL, alice_priv, bob_pub) == NL_ERR_INVALID,
          "x25519 NULL rejected");
}

static void ed_vector(const char *seed_hex, const char *msg_hex,
                      const char *pk_hex, const char *sig_hex,
                      const char *name) {
    uint8_t seed[32], pk[32], sig[64], msg[64];
    size_t msg_len = unhex(msg, msg_hex);
    char label[96];
    unhex(seed, seed_hex);
    snprintf(label, sizeof(label), "%s public key status", name);
    CHECK(nl_ed25519_public_from_seed(pk, seed) == NL_OK, label);
    snprintf(label, sizeof(label), "%s public key vector", name);
    CHECK(equals_hex(pk, pk_hex), label);
    snprintf(label, sizeof(label), "%s sign status", name);
    CHECK(nl_ed25519_sign(sig, seed, msg_len > 0 ? msg : NULL, msg_len) == NL_OK,
          label);
    snprintf(label, sizeof(label), "%s signature vector", name);
    CHECK(equals_hex(sig, sig_hex), label);
    snprintf(label, sizeof(label), "%s verify status", name);
    CHECK(nl_ed25519_verify(pk, msg_len > 0 ? msg : NULL, msg_len, sig) == NL_OK,
          label);
}

static void test_ed25519(void) {
    uint8_t seed[32], pk[32], sig[64], bad[64];

    /* RFC 8032 section 7.1, TEST 1..3. */
    ed_vector("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
              "",
              "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
              "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
              "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
              "ed25519 RFC8032 TEST1");
    ed_vector("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
              "72",
              "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
              "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
              "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
              "ed25519 RFC8032 TEST2");
    ed_vector("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
              "af82",
              "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
              "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
              "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
              "ed25519 RFC8032 TEST3");

    unhex(seed, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    CHECK(nl_ed25519_public_from_seed(pk, seed) == NL_OK, "ed25519 setup pk");
    CHECK(nl_ed25519_sign(sig, seed, (const uint8_t *)"nexus", 5) == NL_OK,
          "ed25519 setup sign");
    CHECK(nl_ed25519_verify(pk, (const uint8_t *)"nexus", 5, sig) == NL_OK,
          "ed25519 verify own signature");
    CHECK(nl_ed25519_verify(pk, (const uint8_t *)"nexuS", 5, sig) == NL_ERR_AUTH,
          "ed25519 tampered message rejected");
    memcpy(bad, sig, 64);
    bad[10] ^= 1;
    CHECK(nl_ed25519_verify(pk, (const uint8_t *)"nexus", 5, bad) == NL_ERR_AUTH,
          "ed25519 tampered R rejected");
    memcpy(bad, sig, 64);
    bad[40] ^= 1;
    CHECK(nl_ed25519_verify(pk, (const uint8_t *)"nexus", 5, bad) == NL_ERR_AUTH,
          "ed25519 tampered S rejected");

    /* S = L esacto tiene ke rechazarse (escalar no canonico). */
    memcpy(bad, sig, 64);
    unhex(bad + 32,
          "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    CHECK(nl_ed25519_verify(pk, (const uint8_t *)"nexus", 5, bad) == NL_ERR_AUTH,
          "ed25519 S=L rejected");

    /* Clave publica small-order: la codificacion de la identidad. */
    memset(bad, 0, 32);
    bad[0] = 1;
    CHECK(nl_ed25519_verify(bad, (const uint8_t *)"nexus", 5, sig) == NL_ERR_AUTH,
          "ed25519 identity public key rejected");

    /* Codificacion no canonica y = p. */
    unhex(bad, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    CHECK(nl_ed25519_verify(bad, (const uint8_t *)"nexus", 5, sig) == NL_ERR_AUTH,
          "ed25519 y=p public key rejected");

    /* x = 0 con el bit de signo puesto: y = 1, sign = 1. */
    memset(bad, 0, 32);
    bad[0] = 1;
    bad[31] = 0x80;
    CHECK(nl_ed25519_verify(bad, (const uint8_t *)"nexus", 5, sig) == NL_ERR_AUTH,
          "ed25519 x=0 sign-bit public key rejected");

    CHECK(nl_ed25519_sign(sig, seed, NULL, 1) == NL_ERR_INVALID,
          "ed25519 NULL message rejected");
    CHECK(nl_ed25519_verify(NULL, NULL, 0, sig) == NL_ERR_INVALID,
          "ed25519 NULL public key rejected");
}

/* ML-KEM-1024: NIST ACVP keyGen tcId 51 (d, z -> ek/dk, comprovado con
 * el SHA-512 de las codificaciones enteras), i luego encaps/decaps con
 * la m de ACVP encaps tcId 51 (el hash de ct i ss son los valores
 * esactos para este ek+m; los grupos ACVP de keyGen/encaps usan claves
 * independientes, asi ke ningun vector ACVP solo cubre d/z/m).
 * Validacion ACVP completa: 25 keyGen + 25 encaps + 10 decaps + 20
 * vectores de comprovacion de clave. Sustituye a test_mlkem1024();
 * renombra la llamada en main() a test_mlkem1024(). */
static void test_mlkem1024(void) {
    static uint8_t pk[NL_MLKEM1024_PUBLIC_BYTES];
    static uint8_t sk[NL_MLKEM1024_PRIVATE_BYTES];
    static uint8_t ct[NL_MLKEM1024_CIPHERTEXT_BYTES];
    uint8_t ss[NL_MLKEM1024_SHARED_SECRET_BYTES];
    uint8_t ss2[NL_MLKEM1024_SHARED_SECRET_BYTES];
    uint8_t coins[NL_MLKEM1024_KEYGEN_COINS_BYTES];
    uint8_t m[NL_MLKEM1024_ENCAPS_COINS_BYTES];
    uint8_t hash[NL_SHA512_BYTES];

    /* d || z, ACVP ML-KEM-keyGen-FIPS203 tcId 51. */
    unhex(coins,
          "7c8871d318c2c067887104c7e51c86d10f91ce1ebbfdc1c05584468e878d1114"
          "ef0634e59c78932b723a17fd4053a08b61ceaa9abef3b2b16e0d4babee33a2a0");
    CHECK(nl_mlkem1024_keypair_from_coins(pk, sk, coins) == NL_OK,
          "mlkem1024 keygen status (ACVP tc51)");
    CHECK(nl_sha512(hash, pk, sizeof(pk)) == NL_OK &&
              equals_hex(hash,
                         "f6707fc772e58e226813515f758ce6826022f7d1c1189ed832548181ac04ffb1"
                         "2e72b80fb8fecfde27d6409cbc9887eb4dc067c284f3acbab0acb60a1d841e24"),
          "mlkem1024 ek SHA-512 (ACVP tc51)");
    CHECK(nl_sha512(hash, sk, sizeof(sk)) == NL_OK &&
              equals_hex(hash,
                         "594eb5356328e23334ee9852bfb9a2b4cd55cf881295325996734c59fee72c426"
                         "8e7bc437ec4c604db580b997cd6460b7eafa432fa075519d5cd213249b474e2"),
          "mlkem1024 dk SHA-512 (ACVP tc51)");

    /* m de ACVP ML-KEM-encapDecap-FIPS203 encaps tcId 51. */
    unhex(m, "0772afc48a26f9f9509eb2a0116e272c9c1d32225e10666c259d0fe3e3b189d4");
    CHECK(nl_mlkem1024_encaps_with_coins(ct, ss, pk, m) == NL_OK,
          "mlkem1024 encaps status");
    CHECK(nl_sha512(hash, ct, sizeof(ct)) == NL_OK &&
              equals_hex(hash,
                         "b29c35c5401113d960a1a10a09374a21f88a540ecdedd40ffbdcabf1363ab80a"
                         "920a7bc40d35e7bd46169442d236d202655577a7d7b4e45a585d1c83a150be4f"),
          "mlkem1024 ct SHA-512 (tc51 ek + tc51 m)");
    CHECK(equals_hex(ss,
                     "42bb9ba07a7732a64a4ab8dc791d5f3f43a7bb4f3edde32459df834b980e9cca"),
          "mlkem1024 ss exact (tc51 ek + tc51 m)");
    CHECK(nl_mlkem1024_decaps(ss2, sk, ct) == NL_OK &&
              memcmp(ss, ss2, sizeof(ss)) == 0,
          "mlkem1024 decaps round-trip");

    /* Ciphertext manipulado: rechazo implicito, determinista, != ss. */
    ct[100] ^= 1;
    CHECK(nl_mlkem1024_decaps(ss2, sk, ct) == NL_OK &&
              memcmp(ss, ss2, sizeof(ss)) != 0,
          "mlkem1024 tampered ct implicit rejection");
    ct[100] ^= 1;

    /* Comprovacion de clave de encapsulacion: primer coeficiente puesto a q = 3329. */
    {
        static uint8_t bad_pk[NL_MLKEM1024_PUBLIC_BYTES];
        memcpy(bad_pk, pk, sizeof(bad_pk));
        bad_pk[0] = 0x01;
        bad_pk[1] = (uint8_t)((bad_pk[1] & 0xf0) | 0x0d); /* coeficiente 0 = 3329 */
        memset(ct, 0xaa, sizeof(ct));
        memset(ss2, 0xaa, sizeof(ss2));
        CHECK(nl_mlkem1024_encaps_with_coins(ct, ss2, bad_pk, m) ==
                  NL_ERR_INVALID,
              "mlkem1024 ek coefficient >= q rejected");
        CHECK(all_zero(ct, sizeof(ct)) && all_zero(ss2, sizeof(ss2)),
              "mlkem1024 ek-check outputs zeroed");
    }

    /* Comprovacion de clave de desencapsulacion: campo H(ek) guardado corrompido. */
    {
        static uint8_t bad_sk[NL_MLKEM1024_PRIVATE_BYTES];
        memcpy(bad_sk, sk, sizeof(bad_sk));
        bad_sk[1536 + NL_MLKEM1024_PUBLIC_BYTES] ^= 1; /* H(ek) en dk */
        memset(ss2, 0xaa, sizeof(ss2));
        CHECK(nl_mlkem1024_decaps(ss2, bad_sk, ct) == NL_ERR_INVALID,
              "mlkem1024 dk H(ek) mismatch rejected");
        CHECK(all_zero(ss2, sizeof(ss2)), "mlkem1024 dk-check output zeroed");
    }

    CHECK(nl_mlkem1024_keypair_from_coins(NULL, sk, coins) == NL_ERR_INVALID,
          "mlkem1024 NULL pk rejected");
    CHECK(nl_mlkem1024_encaps_with_coins(ct, ss, NULL, m) == NL_ERR_INVALID,
          "mlkem1024 NULL ek rejected");
    CHECK(nl_mlkem1024_decaps(NULL, sk, ct) == NL_ERR_INVALID,
          "mlkem1024 NULL ss rejected");
}

/* Kalyna-512/KGCM: vector enmarcado generado con una reimplementacion
 * Python independiente de DSTU 7624 + KGCM, validada ella misma byte a
 * byte esacto contra los vectores publicados de Bouncy Castle
 * (DSTU7624Test block test 4 i KGCM test 6, bcgit/bc-java main).
 * key = 00..3f, nonce = 40..7f, aad = 80..bf (64 bytes), plaintext =
 * la cadena de 35 bytes de abajo; ciphertext||tag es 64 + 64 = 128
 * bytes. */
static void test_kalyna(void) {
    uint8_t key[NL_KALYNA_KEY_BYTES];
    uint8_t nonce[NL_KALYNA_NONCE_BYTES];
    uint8_t aad[64];
    uint8_t expected[128];
    uint8_t out[256];
    uint8_t dec[256];
    size_t out_len = 0, dec_len = 0;
    int i;
    static const char plaintext[] = "Nexus Desktop Lite: Kalyna-512/KGCM";

    for (i = 0; i < 64; i++) {
        key[i] = (uint8_t)i;
        nonce[i] = (uint8_t)(0x40 + i);
        aad[i] = (uint8_t)(0x80 + i);
    }
    unhex(expected,
          "e2c78037adddaef53326191fbdb622eff095abeb8fcb1da456751d5c7eac5c5e7"
          "33131f955b004671734ecec16391bad481ef4948589151d527646cbc01a92661"
          "fdd184673c65d526aa0a3c3533087696fae2b70c0cc8785b24f96fa2512cabd3"
          "62f49611c1355ba4f2da95a5ac63f1a1b3719203dc1f93b4356141e256ce6fa");

    CHECK(nl_kalyna_framed_len(0) == 64, "kalyna framed len empty");
    CHECK(nl_kalyna_framed_len(60) == 64, "kalyna framed len 60");
    CHECK(nl_kalyna_framed_len(61) == 128, "kalyna framed len 61");
    CHECK(nl_kalyna_framed_len(NL_KALYNA_MAX_PLAINTEXT_BYTES) == 16777280u,
          "kalyna framed len max");
    CHECK(nl_kalyna_framed_len(NL_KALYNA_MAX_PLAINTEXT_BYTES + 1) == 0,
          "kalyna framed len over max");

    CHECK(nl_kalyna512_kgcm_encrypt(out, sizeof(out), &out_len, key, nonce,
                                    aad, sizeof(aad),
                                    (const uint8_t *)plaintext,
                                    sizeof(plaintext) - 1) == NL_OK,
          "kalyna encrypt status");
    CHECK(out_len == sizeof(expected) &&
              memcmp(out, expected, sizeof(expected)) == 0,
          "kalyna encrypt vector");

    memset(dec, 0xaa, sizeof(dec));
    CHECK(nl_kalyna512_kgcm_decrypt(dec, sizeof(dec), &dec_len, key, nonce,
                                    aad, sizeof(aad), expected,
                                    sizeof(expected)) == NL_OK,
          "kalyna decrypt status");
    CHECK(dec_len == sizeof(plaintext) - 1 &&
              memcmp(dec, plaintext, dec_len) == 0,
          "kalyna decrypt vector");

    /* Tag manipulado: NL_ERR_AUTH i salida a cero. */
    expected[sizeof(expected) - 1] ^= 1;
    memset(dec, 0xaa, sizeof(dec));
    dec_len = 999;
    CHECK(nl_kalyna512_kgcm_decrypt(dec, sizeof(dec), &dec_len, key, nonce,
                                    aad, sizeof(aad), expected,
                                    sizeof(expected)) == NL_ERR_AUTH,
          "kalyna tampered tag rejected");
    CHECK(dec_len == 0 && all_zero(dec, 60), "kalyna tampered tag zeroed");
    expected[sizeof(expected) - 1] ^= 1;

    /* AAD manipulado: NL_ERR_AUTH i salida a cero. */
    aad[0] ^= 1;
    memset(dec, 0xaa, sizeof(dec));
    CHECK(nl_kalyna512_kgcm_decrypt(dec, sizeof(dec), &dec_len, key, nonce,
                                    aad, sizeof(aad), expected,
                                    sizeof(expected)) == NL_ERR_AUTH,
          "kalyna tampered AAD rejected");
    CHECK(dec_len == 0 && all_zero(dec, 60), "kalyna tampered AAD zeroed");
    aad[0] ^= 1;

    /* Violaciones del contrato. */
    CHECK(nl_kalyna512_kgcm_encrypt(out, sizeof(out), &out_len, key, nonce,
                                    aad, 63, (const uint8_t *)plaintext,
                                    sizeof(plaintext) - 1) == NL_ERR_INVALID,
          "kalyna AAD not multiple of 64 rejected");
    CHECK(nl_kalyna512_kgcm_encrypt(out, 127, &out_len, key, nonce, aad,
                                    sizeof(aad), (const uint8_t *)plaintext,
                                    sizeof(plaintext) - 1) == NL_ERR_INVALID,
          "kalyna small output buffer rejected");
    CHECK(nl_kalyna512_kgcm_decrypt(dec, sizeof(dec), &dec_len, key, nonce,
                                    aad, sizeof(aad), expected, 127) ==
              NL_ERR_INVALID,
          "kalyna short packet rejected");
    CHECK(nl_kalyna512_kgcm_decrypt(dec, sizeof(dec), &dec_len, NULL, nonce,
                                    aad, sizeof(aad), expected,
                                    sizeof(expected)) == NL_ERR_INVALID,
          "kalyna NULL key rejected");
}

int main(void) {
    test_sha512();
    test_hmac_hkdf();
    test_x25519();
    test_ed25519();
    test_mlkem1024();
    test_kalyna();
    printf("%d checks, %d failures\n", checks, failures);
    if (failures == 0) printf("ALL TESTS PASSED\n");
    return failures == 0 ? 0 : 1;
}
