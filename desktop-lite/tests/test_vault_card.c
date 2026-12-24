/* SPDX-License-Identifier: CC0-1.0
 * Tests L2b1: vault con KDF calibrado i tarjeta v2/v1. Vectores
 * PBKDF2-HMAC-SHA512 conocidos i id/huella calculados como
 * ContactCard.idOf / IdentityVerifier.fingerprint de Kotlin.
 * El vault de test usa el suelo de iteraciones a proposito: es el
 * minimo real, no un atajo de test. */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nexus_lite/card.h"
#include "nexus_lite/vault.h"
#include "nexus_lite/wire.h"

#ifdef _WIN32
#include <direct.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

static int failures;

#define CHECK(cond, name)                                                  \
    do {                                                                   \
        if (cond) {                                                        \
            printf("ok: %s\n", name);                                      \
        } else {                                                           \
            printf("FALLO: %s\n", name);                                   \
            failures++;                                                    \
        }                                                                  \
    } while (0)

static int hex_equal(const uint8_t *data, const char *hex)
{
    size_t i;
    for (i = 0; hex[i * 2] != '\0'; i++) {
        char pair[3] = {hex[i * 2], hex[i * 2 + 1], '\0'};
        if (data[i] != (uint8_t)strtol(pair, NULL, 16)) return 0;
    }
    return 1;
}

static void test_pbkdf2(void)
{
    uint8_t out[64];
    CHECK(nl_pbkdf2_sha512_64(out, (const uint8_t *)"password", 8,
                              (const uint8_t *)"salt", 4, 1) == NL_OK &&
              hex_equal(out,
                        "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d"
                        "513554e1c8cf252c02d470a285a0501bad999bfe943c08f0"
                        "50235d7d68b1da55e63f73b60a57fce"),
          "pbkdf2 c=1 vector");
    CHECK(nl_pbkdf2_sha512_64(out, (const uint8_t *)"password", 8,
                              (const uint8_t *)"salt", 4, 2) == NL_OK &&
              hex_equal(out,
                        "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713"
                        "f18aefdb866d53cf76cab2868a39b9f7840edce4fef5a82b"
                        "e67335c77a6068e04112754f27ccf4e"),
          "pbkdf2 c=2 vector");
    CHECK(nl_kdf_calibrate(2500, NL_KDF_FLOOR_ITERATIONS,
                           NL_KDF_CEILING_ITERATIONS) >=
              NL_KDF_FLOOR_ITERATIONS,
          "calibrado nunca baja del suelo");
    CHECK(nl_kdf_calibrate(2500, NL_KDF_FLOOR_ITERATIONS,
                           NL_KDF_CEILING_ITERATIONS) <=
              NL_KDF_CEILING_ITERATIONS,
          "calibrado nunca pasa del techo");
}

static nl_vault vault;
static const char *dir = "build-test-vault-l2b1";

static void cleanup(void)
{
    char path[256];
    snprintf(path, sizeof(path), "%s/nexus.vault", dir);
    remove(path);
    snprintf(path, sizeof(path), "%s/vault.salt", dir);
    remove(path);
#ifdef _WIN32
    _rmdir(dir);
#else
    rmdir(dir);
#endif
}

static void test_vault(void)
{
    uint8_t value[64];
    size_t len = 0;
    int64_t generation;
    cleanup();
    CHECK(nl_vault_open(&vault, dir,
                        (const uint8_t *)"contrasena-larga-de-test", 24,
                        1, NL_KDF_FLOOR_ITERATIONS) == NL_OK,
          "vault se crea");
    CHECK(vault.iterations == NL_KDF_FLOOR_ITERATIONS,
          "iteraciones guardadas");
    CHECK(nl_vault_put(&vault, "identity", (const uint8_t *)"secreto", 7) ==
              NL_OK,
          "put");
    nl_vault_batch_begin(&vault);
    CHECK(nl_vault_put(&vault, "settings", (const uint8_t *)"alias", 5) ==
              NL_OK,
          "put en batch");
    CHECK(nl_vault_put(&vault, "contact/abc", (const uint8_t *)"tarjeta",
                       7) == NL_OK,
          "put contacto en batch");
    CHECK(nl_vault_batch_end(&vault) == NL_OK, "batch commit");
    generation = nl_vault_generation(&vault);
    CHECK(generation >= 2, "vaultGen sube");
    nl_vault_close(&vault);

    CHECK(nl_vault_open(&vault, dir,
                        (const uint8_t *)"contrasena-mala-larga", 21,
                        0, 0) == NL_ERR_AUTH,
          "contrasena mala no abre");
    CHECK(nl_vault_open(&vault, dir,
                        (const uint8_t *)"contrasena-larga-de-test", 24,
                        0, 0) == NL_OK,
          "vault reabre");
    CHECK(nl_vault_get(&vault, "identity", value, sizeof(value), &len) ==
                  NL_OK &&
              len == 7 && memcmp(value, "secreto", 7) == 0,
          "valor sobrevive al reinicio");
    CHECK(nl_vault_has(&vault, "contact/abc"), "contacto sigue ahi");
    CHECK(nl_vault_delete(&vault, "contact/abc") == NL_OK &&
              !nl_vault_has(&vault, "contact/abc"),
          "delete");
    nl_vault_close(&vault);

    /* Manipular un byte del archivo tiene k romper la autenticacion. */
    {
        char path[256];
        FILE *f;
        long size;
        snprintf(path, sizeof(path), "%s/nexus.vault", dir);
        f = fopen(path, "r+b");
        CHECK(f != NULL, "abrir vault para manipular");
        if (f != NULL) {
            int byte;
            fseek(f, 0, SEEK_END);
            size = ftell(f);
            fseek(f, size - 1, SEEK_SET);
            byte = fgetc(f);
            fseek(f, size - 1, SEEK_SET);
            fputc(byte ^ 1, f);
            fclose(f);
        }
    }
    CHECK(nl_vault_open(&vault, dir,
                        (const uint8_t *)"contrasena-larga-de-test", 24,
                        0, 0) == NL_ERR_AUTH,
          "vault manipulado no abre");
    cleanup();
}

static void test_card(void)
{
    static nl_identity identity;
    static nl_prekeys prekeys;
    static nl_card card;
    static nl_card parsed;
    static char text[NL_CARD_TEXT_MAX];
    uint8_t random48[48];
    uint8_t coins[112];
    const char *addresses[3] = {"relay:relay.example:47110",
                                "relay:relay.example:47110",
                                "tcp:192.168.1.5:47110"};
    const int64_t now = 1767225600000LL; /* 2026-01-01 */
    size_t i;
    char id[33];
    char fingerprint[72];
    uint8_t key[32];

    for (i = 0; i < sizeof(random48); i++) random48[i] = (uint8_t)(i + 1);
    for (i = 0; i < sizeof(coins); i++) coins[i] = (uint8_t)(0xa0 + i);
    CHECK(nl_identity_from_random(&identity, random48) == NL_OK,
          "identidad desde aleatorio fijo");
    CHECK(nl_prekeys_create(&prekeys, &identity, 3, now, coins) == NL_OK,
          "prekeys v2 firmadas");
    CHECK(nl_bundle_authentic(&prekeys.bundle), "bundle autentico");
    CHECK(nl_bundle_usable_at(&prekeys.bundle, now), "bundle usable");
    CHECK(!nl_bundle_usable_at(&prekeys.bundle,
                               now + NL_BUNDLE_LIFETIME_MILLIS + 1),
          "bundle caducado no usable");

    CHECK(nl_card_issue(&card, &identity, "Alicia", &prekeys.bundle,
                        addresses, 3, now,
                        now + NL_CARD_LIFETIME_MILLIS, 7) == NL_OK,
          "tarjeta v2 emitida");
    CHECK(card.address_count == 2, "direcciones deduplicadas");
    CHECK(nl_card_to_text(&card, 0, text, sizeof(text)) == NL_OK &&
              strncmp(text, "nexus2:", 7) == 0,
          "texto nexus2");
    CHECK(nl_card_from_text(&parsed, text) == NL_OK &&
              parsed.version == 2 && parsed.generation == 7 &&
              strcmp(parsed.alias, "Alicia") == 0 &&
              parsed.address_count == 2 &&
              memcmp(parsed.bundle.identity_key, identity.public_key,
                     32) == 0,
          "tarjeta ida i buelta");
    CHECK(nl_card_to_text(&card, 1, text, sizeof(text)) == NL_OK &&
              strncmp(text, "NEXUS2:", 7) == 0 &&
              nl_card_from_text(&parsed, text) == NL_OK &&
              parsed.generation == 7,
          "tarjeta QR Base45 ida i buelta");

    /* Alias manipulado: la firma entera tiene k rechazarla. */
    {
        static uint8_t bytes[NL_CARD_BYTES_MAX];
        size_t len = 0;
        CHECK(nl_card_serialize(&card, bytes, sizeof(bytes), &len) ==
              NL_OK,
              "serializar tarjeta");
        bytes[10] ^= 1; /* dentro del alias firmado */
        CHECK(nl_card_parse(&parsed, bytes, len) == NL_ERR_AUTH,
              "tarjeta manipulada rechazada");
    }

    /* Prekeys privadas ida i buelta (formato LocalPrekeys). */
    {
        static uint8_t bytes[8192];
        static nl_prekeys back;
        size_t len = 0;
        CHECK(nl_prekeys_serialize(&prekeys, bytes, sizeof(bytes), &len) ==
                  NL_OK &&
              nl_prekeys_parse(&back, bytes, len) == NL_OK &&
              memcmp(back.kem_private, prekeys.kem_private,
                     NL_MLKEM1024_PRIVATE_BYTES) == 0 &&
              back.bundle.generation == 3,
              "prekeys privadas ida i buelta");
    }

    for (i = 0; i < 32; i++) key[i] = (uint8_t)i;
    nl_contact_id(key, id);
    CHECK(strcmp(id, "da2507815c0614bf4f14fe10100ee688") == 0,
          "contact id como Kotlin");
    nl_fingerprint(key, fingerprint);
    CHECK(strcmp(fingerprint,
                 "2ca5a 46165 c7980 844df 90d91 6d459 a466a 3fc9a 5a623 "
                 "303c0 793fd 4adab") == 0,
          "huella como Kotlin");

    CHECK(nl_address_valid("relay:relay.example:47110"), "direccion ok");
    CHECK(!nl_address_valid("http:relay.example:47110"), "esquema malo");
    CHECK(!nl_address_valid("relay:relay.example:0"), "puerto malo");
    CHECK(nl_address_valid("relay:mi-relay.example:47110"),
          "host con guion ok");
    CHECK(nl_address_private("tcp:192.168.1.5:47110"), "privada LAN");
    CHECK(nl_address_private("tcp:127.0.0.1:47110"), "loopback");
    CHECK(!nl_address_private("relay:relay.example:47110"),
          "publica no privada");
    nl_wipe(&identity, sizeof(identity));
    nl_wipe(&prekeys, sizeof(prekeys));
}

int main(void)
{
    test_pbkdf2();
    test_vault();
    test_card();
    if (failures > 0) {
        printf("%d fallos\n", failures);
        return 1;
    }
    printf("todo ok\n");
    return 0;
}
