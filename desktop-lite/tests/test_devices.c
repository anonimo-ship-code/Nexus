/* SPDX-License-Identifier: CC0-1.0
 * Tests L3a: dispositivos vinculados sin red. Primario i vinculado
 * simulados con aleatorio fijo: certificado ida i buelta i
 * manipulado rechazado, tarjeta v3 en texto i QR, certificado
 * caducado o de otra epoca invalida la tarjeta, solicitud de
 * emparejamiento ida i buelta i caducada rechazada, respuesta
 * sellada ida i buelta, nonce equivocado i respuesta manipulada
 * rechazados. */
#include <stdio.h>
#include <string.h>

#include "nexus_lite/card.h"
#include "nexus_lite/devices.h"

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

static nl_identity primary;
static nl_identity device;
static nl_prekeys primary_prekeys;
static nl_prekeys device_prekeys;
static nl_device_cert primary_cert;
static nl_device_cert device_cert;
static nl_linked_device devices[2];
static nl_account_card card;
static const int64_t NOW = 1767225600000LL; /* 2026-01-01 */

static void fill(uint8_t *data, size_t len, unsigned start)
{
    size_t i;
    for (i = 0; i < len; i++) data[i] = (uint8_t)(start + i);
}

static void setup(void)
{
    uint8_t random48[48];
    uint8_t coins[112];
    fill(random48, sizeof(random48), 1);
    CHECK(nl_identity_from_random(&primary, random48) == NL_OK,
          "identidad primaria");
    fill(random48, sizeof(random48), 101);
    CHECK(nl_identity_from_random(&device, random48) == NL_OK,
          "identidad del ordenador");
    fill(coins, sizeof(coins), 0xa0);
    CHECK(nl_prekeys_create(&primary_prekeys, &primary, 1, NOW,
                            coins) == NL_OK,
          "prekeys del primario");
    fill(coins, sizeof(coins), 0x40);
    CHECK(nl_prekeys_create(&device_prekeys, &device, 1, NOW,
                            coins) == NL_OK,
          "prekeys del ordenador");
    CHECK(nl_device_cert_issue(&primary_cert, &primary,
                               primary.public_key, primary.id,
                               "Movil principal", "Android",
                               &primary_prekeys.bundle, NOW,
                               0) == NL_OK,
          "certificado del primario");
    CHECK(nl_device_cert_issue(&device_cert, &primary,
                               device.public_key, device.id,
                               "Ordenador", "Linux",
                               &device_prekeys.bundle, NOW,
                               0) == NL_OK,
          "certificado del ordenador");
    memset(devices, 0, sizeof(devices));
    devices[0].has_cert = 1;
    devices[0].cert = primary_cert;
    devices[0].bundle = primary_prekeys.bundle;
    strcpy(devices[0].addresses[0], "relay:relay.example:47110");
    devices[0].address_count = 1;
    devices[1].has_cert = 1;
    devices[1].cert = device_cert;
    devices[1].bundle = device_prekeys.bundle;
    strcpy(devices[1].addresses[0], "relay:relay.example:47110");
    strcpy(devices[1].addresses[1], "tcp:192.168.1.5:47110");
    devices[1].address_count = 2;
    CHECK(nl_account_card_issue(&card, &primary, "Alicia", devices, 2,
                                NOW, NOW + NL_CARD_LIFETIME_MILLIS, 1,
                                0) == NL_OK,
          "tarjeta v3 emitida");
}

static void test_cert(void)
{
    static uint8_t bytes[NL_CERT_BYTES_MAX];
    static nl_device_cert parsed;
    uint8_t hash[32];
    size_t len = 0;
    nl_device_bundle_hash(&device_prekeys.bundle, hash);
    CHECK(memcmp(hash, device_cert.bundle_hash, 32) == 0,
          "hash del bundle como en el certificado");
    CHECK(device_cert.capabilities == NL_DEVICE_CAP_MESSAGE &&
              device_cert.expires_at ==
                  NOW + NL_CERT_LIFETIME_MILLIS &&
              memcmp(device_cert.account_key, primary.public_key,
                     32) == 0,
          "certificado con 90 dias i cuenta del primario");
    CHECK(nl_device_cert_valid_at(&device_cert, NOW),
          "certificado valido ahora");
    CHECK(!nl_device_cert_valid_at(
              &device_cert, NOW + NL_CERT_LIFETIME_MILLIS),
          "certificado caducado no valido");
    CHECK(!nl_device_cert_valid_at(&device_cert, NOW - 10LL * 60 * 1000),
          "certificado del futuro no valido");
    CHECK(nl_device_cert_serialize(&device_cert, bytes, sizeof(bytes),
                                   &len) == NL_OK &&
              nl_device_cert_parse(&parsed, bytes, len) == NL_OK &&
              strcmp(parsed.name, "Ordenador") == 0 &&
              strcmp(parsed.platform, "Linux") == 0 &&
              memcmp(parsed.device_key, device.public_key, 32) == 0 &&
              memcmp(parsed.device_id, device.id, 16) == 0,
          "certificado ida i buelta");
    bytes[len - 1] ^= 1; /* ultimo byte de la firma */
    CHECK(nl_device_cert_parse(&parsed, bytes, len) == NL_ERR_AUTH,
          "certificado manipulado rechazado");
}

static void test_linked_and_card(void)
{
    static uint8_t bytes[NL_ACCOUNT_CARD_BYTES_MAX];
    static nl_linked_device linked;
    static nl_account_card parsed;
    static char text[NL_ACCOUNT_CARD_TEXT_MAX];
    size_t len = 0;
    const nl_linked_device *found;
    CHECK(nl_linked_device_serialize(&devices[1], bytes,
                                     sizeof(bytes), &len) == NL_OK &&
              nl_linked_device_parse(&linked, bytes, len) == NL_OK &&
              linked.has_cert && linked.address_count == 2 &&
              strcmp(linked.cert.name, "Ordenador") == 0,
          "dispositivo vinculado ida i buelta");
    CHECK(nl_account_card_serialize(&card, bytes, sizeof(bytes),
                                    &len) == NL_OK &&
              nl_account_card_parse(&parsed, bytes, len, NOW, 1) ==
                  NL_OK &&
              parsed.device_count == 2 &&
              strcmp(parsed.alias, "Alicia") == 0 &&
              parsed.generation == 1 && parsed.revocation_epoch == 0,
          "tarjeta v3 ida i buelta");
    found = nl_account_card_primary(&parsed);
    CHECK(found != NULL &&
              memcmp(found->bundle.identity_key, primary.public_key,
                     32) == 0,
          "primario de la tarjeta");
    found = nl_account_card_find(&parsed, device.public_key);
    CHECK(found != NULL && strcmp(found->cert.name, "Ordenador") == 0,
          "buscar el ordenador en la tarjeta");
    {
        static const uint8_t unknown[32] = {0};
        CHECK(nl_account_card_find(&parsed, unknown) == NULL,
              "clave k no esta no se encuentra");
    }
    CHECK(nl_account_card_to_text(&card, 0, text, sizeof(text)) ==
                  NL_OK &&
              strncmp(text, "nexus3:", 7) == 0 &&
              nl_account_card_is_text(text) &&
              nl_account_card_from_text(&parsed, text, NOW) == NL_OK &&
              parsed.device_count == 2,
          "tarjeta v3 texto nexus3 ida i buelta");
    CHECK(nl_account_card_to_text(&card, 1, text, sizeof(text)) ==
                  NL_OK &&
              strncmp(text, "NEXUS3:", 7) == 0 &&
              nl_account_card_is_text(text) &&
              nl_account_card_from_text(&parsed, text, NOW) == NL_OK &&
              strcmp(parsed.alias, "Alicia") == 0,
          "tarjeta v3 QR Base45 ida i buelta");
    CHECK(!nl_account_card_is_text("nexus2:loquesea") &&
              !nl_account_card_is_text(NULL),
          "un nexus2 no es tarjeta v3");
    /* Alias manipulado: la firma entera tiene k rechazarla. */
    CHECK(nl_account_card_serialize(&card, bytes, sizeof(bytes),
                                    &len) == NL_OK,
          "serializar tarjeta pa manipular");
    bytes[10] ^= 1; /* dentro del alias firmado */
    CHECK(nl_account_card_parse(&parsed, bytes, len, NOW, 1) ==
              NL_ERR_AUTH,
          "tarjeta manipulada rechazada");
}

static void test_card_invalid_certs(void)
{
    static uint8_t bytes[NL_ACCOUNT_CARD_BYTES_MAX];
    static nl_account_card parsed;
    static nl_account_card other;
    static nl_linked_device copy[2];
    size_t len = 0;
    int64_t past = NOW - 100LL * 24 * 3600 * 1000;
    /* Certificados emitidos hace 100 dias: caducaron hace 10. La
     * tarjeta firmada entoces no vale con vigencia, pero si se
     * recarga sin exigirla las firmas siguen siendo buenas. */
    memcpy(copy, devices, sizeof(copy));
    CHECK(nl_device_cert_issue(&copy[0].cert, &primary,
                               primary.public_key, primary.id,
                               "Movil principal", "Android",
                               &primary_prekeys.bundle, past,
                               0) == NL_OK &&
              nl_device_cert_issue(&copy[1].cert, &primary,
                                   device.public_key, device.id,
                                   "Ordenador", "Linux",
                                   &device_prekeys.bundle, past,
                                   0) == NL_OK &&
              nl_account_card_issue(&other, &primary, "Alicia", copy,
                                    2, past,
                                    past + NL_CARD_LIFETIME_MILLIS, 1,
                                    0) == NL_OK &&
              nl_account_card_serialize(&other, bytes, sizeof(bytes),
                                        &len) == NL_OK,
          "tarjeta vieja con certificados caducados");
    CHECK(nl_account_card_parse(&parsed, bytes, len, NOW, 1) != NL_OK,
          "certificado caducado invalida la tarjeta");
    CHECK(nl_account_card_parse(&parsed, bytes, len, NOW, 0) == NL_OK,
          "sin exigir vigencia la tarjeta vieja se recarga");
    /* Certificado de otra epoca de revocacion k la tarjeta. */
    memcpy(copy, devices, sizeof(copy));
    CHECK(nl_device_cert_issue(&copy[1].cert, &primary,
                               device.public_key, device.id,
                               "Ordenador", "Linux",
                               &device_prekeys.bundle, NOW,
                               1) == NL_OK &&
              nl_account_card_issue(&other, &primary, "Alicia", copy,
                                    2, NOW,
                                    NOW + NL_CARD_LIFETIME_MILLIS, 2,
                                    0) == NL_OK &&
              nl_account_card_serialize(&other, bytes, sizeof(bytes),
                                        &len) == NL_OK,
          "tarjeta con certificado de otra epoca");
    CHECK(nl_account_card_parse(&parsed, bytes, len, NOW, 1) != NL_OK &&
              nl_account_card_parse(&parsed, bytes, len, NOW, 0) !=
                  NL_OK,
          "epoca distinta invalida la tarjeta siempre");
}

static nl_pairing_request request;
static uint8_t nonce[16];

static void test_pairing_request(void)
{
    static uint8_t bytes[NL_PAIRING_REQUEST_BYTES_MAX];
    static nl_pairing_request parsed;
    static char text[NL_PAIRING_TEXT_MAX];
    const char *addresses[3] = {"relay:relay.example:47110",
                                "relay:relay.example:47110",
                                "http:malo.example:1"};
    size_t len = 0;
    fill(nonce, sizeof(nonce), 0x70);
    CHECK(nl_pairing_request_create(&request, &device, "Ordenador",
                                    "Linux", &device_prekeys.bundle,
                                    addresses, 3, NOW,
                                    nonce) == NL_OK &&
              request.address_count == 1 &&
              request.expires_at == NOW + NL_PAIRING_LIFETIME_MILLIS,
          "solicitud creada i direcciones limpias");
    CHECK(nl_pairing_request_serialize(&request, bytes, sizeof(bytes),
                                       &len) == NL_OK &&
              nl_pairing_request_parse(&parsed, bytes, len, NOW) ==
                  NL_OK &&
              memcmp(parsed.nonce, nonce, 16) == 0 &&
              memcmp(parsed.bundle.identity_key, device.public_key,
                     32) == 0,
          "solicitud ida i buelta");
    CHECK(nl_pairing_request_parse(
              &parsed, bytes, len,
              NOW + NL_PAIRING_LIFETIME_MILLIS + 1) != NL_OK,
          "solicitud caducada rechazada");
    bytes[len - 1] ^= 1; /* firma */
    CHECK(nl_pairing_request_parse(&parsed, bytes, len, NOW) ==
              NL_ERR_AUTH,
          "solicitud manipulada rechazada");
    CHECK(nl_pairing_request_to_text(&request, 0, text,
                                     sizeof(text)) == NL_OK &&
              strncmp(text, "nexuslink1:", 11) == 0 &&
              nl_pairing_is_request_text(text) &&
              !nl_pairing_is_response_text(text) &&
              nl_pairing_request_from_text(&parsed, text, NOW) ==
                  NL_OK &&
              strcmp(parsed.name, "Ordenador") == 0,
          "solicitud texto nexuslink1 ida i buelta");
    CHECK(nl_pairing_request_to_text(&request, 1, text,
                                     sizeof(text)) == NL_OK &&
              strncmp(text, "NEXUSLINK1:", 11) == 0 &&
              nl_pairing_request_from_text(&parsed, text, NOW) ==
                  NL_OK,
          "solicitud QR Base45 ida i buelta");
    CHECK(nl_pairing_request_from_text(
              &parsed, text,
              NOW + NL_PAIRING_LIFETIME_MILLIS + 1) != NL_OK,
          "solicitud QR caducada rechazada");
}

static void test_pairing_response(void)
{
    static char text[NL_PAIRING_RESPONSE_TEXT_MAX];
    static nl_device_cert cert;
    static nl_account_card opened;
    uint8_t coins[128];
    uint8_t wrong_nonce[16];
    size_t at;
    fill(coins, sizeof(coins), 0x20);
    CHECK(nl_pairing_response_seal(&request, &device_cert, &card,
                                   coins, 0, text,
                                   sizeof(text)) == NL_OK &&
              strncmp(text, "nexuslink2:", 11) == 0 &&
              nl_pairing_is_response_text(text) &&
              !nl_pairing_is_request_text(text),
          "respuesta sellada nexuslink2");
    CHECK(nl_pairing_response_open(text, &device_prekeys, nonce, NOW,
                                   &cert, &opened) == NL_OK &&
              memcmp(cert.device_key, device.public_key, 32) == 0 &&
              opened.device_count == 2 &&
              strcmp(opened.alias, "Alicia") == 0,
          "respuesta abierta con certificado i tarjeta");
    fill(wrong_nonce, sizeof(wrong_nonce), 0x90);
    CHECK(nl_pairing_response_open(text, &device_prekeys, wrong_nonce,
                                   NOW, &cert, &opened) != NL_OK,
          "nonce equivocado rechazado");
    /* Un caracter cambiado en mitad del Base64url rompe el sellado. */
    at = strlen(text) / 2;
    text[at] = text[at] == 'A' ? 'B' : 'A';
    CHECK(nl_pairing_response_open(text, &device_prekeys, nonce, NOW,
                                   &cert, &opened) != NL_OK,
          "respuesta manipulada rechazada");
    CHECK(nl_pairing_response_seal(&request, &device_cert, &card,
                                   coins, 1, text,
                                   sizeof(text)) == NL_OK &&
              strncmp(text, "NEXUSLINK2:", 11) == 0 &&
              nl_pairing_response_open(text, &device_prekeys, nonce,
                                       NOW, &cert, &opened) == NL_OK &&
              opened.device_count == 2,
          "respuesta QR Base45 ida i buelta");
    /* Las preclaves del primario no abren la respuesta del
     * ordenador: solo el k pidio vincularse puede. */
    CHECK(nl_pairing_response_open(text, &primary_prekeys, nonce, NOW,
                                   &cert, &opened) != NL_OK,
          "otro dispositivo no abre la respuesta");
}

int main(void)
{
    setup();
    test_cert();
    test_linked_and_card();
    test_card_invalid_certs();
    test_pairing_request();
    test_pairing_response();
    nl_wipe(&primary, sizeof(primary));
    nl_wipe(&device, sizeof(device));
    nl_wipe(&primary_prekeys, sizeof(primary_prekeys));
    nl_wipe(&device_prekeys, sizeof(device_prekeys));
    if (failures > 0) {
        printf("%d fallos\n", failures);
        return 1;
    }
    printf("todo ok\n");
    return 0;
}
