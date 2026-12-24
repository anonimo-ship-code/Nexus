/* SPDX-License-Identifier: CC0-1.0
 * Dispositivos vinculados Lite (fase L3a), byte a byte como
 * Devices.kt de Android (D2): certificado de dispositivo firmado
 * por la primaria ("NEXUS/v3/device", 90 dias, epoca de
 * revocacion), tarjeta de cuenta v3 con asta 5 dispositivos
 * ("NEXUS/v3/card", nexus3:/NEXUS3:), solicitud de
 * emparejamiento del ordenador ("NEXUS/v3/pair-request",
 * nexuslink1:/NEXUSLINK1:, caduca en 10 minutos) i respuesta
 * sellada del primario ("NEXUS/v3/pair-response" +
 * "NEXUS/v3/pair-response-key", nexuslink2:/NEXUSLINK2:,
 * ML-KEM-1024 + X25519 + Kalyna, atada al nonce de la solicitud).
 * La clave primaria nunca sale del movil: el ordenador tiene su
 * propia identidad i solo el certificado lo ata a la cuenta.
 * Sin asignacion dinamica ni hilos: estructuras fijas i buffers
 * estaticos dentro de devices.c (unos 105 KiB de BSS en total,
 * documentados alli). La aleatoriedad la pone el ke llama desde
 * el CSPRNG de la plataforma, como en el resto del Lite.
 * Errores: NL_ERR_INVALID si algo esta mal formado o caducado,
 * NL_ERR_AUTH si una firma o el sellado no verifican. */
#ifndef NEXUS_LITE_DEVICES_H
#define NEXUS_LITE_DEVICES_H

#include <stddef.h>
#include <stdint.h>
#include "nexus_lite/card.h"
#include "nexus_lite/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NL_MAX_DEVICES 5u
#define NL_DEVICE_NAME_MAX 64u
#define NL_DEVICE_PLATFORM_MAX 32u
#define NL_ACCOUNT_CARD_BYTES_MAX 16384u
#define NL_ACCOUNT_CARD_TEXT_MAX 24576u
#define NL_PAIRING_TEXT_MAX 8192u
#define NL_CERT_LIFETIME_MILLIS (90LL * 24 * 3600 * 1000)
#define NL_PAIRING_LIFETIME_MILLIS (10LL * 60 * 1000)

/* Extras pa dimensionar buffers sin adivinar: la respuesta sellada
 * lleva certificado + tarjeta v3 enteros, asi k su texto es mucho
 * mas grande k el de la solicitud (NL_PAIRING_TEXT_MAX es solo pa
 * la solicitud). */
#define NL_DEVICE_CAP_MESSAGE 1
#define NL_CERT_BYTES_MAX 512u
#define NL_LINKED_DEVICE_BYTES_MAX 4096u
#define NL_PAIRING_REQUEST_BYTES_MAX 4096u
#define NL_PAIRING_RESPONSE_TEXT_MAX 28672u

typedef struct {
    uint8_t account_key[32];
    uint8_t device_key[32];
    uint8_t device_id[16];
    char name[65];
    char platform[33];
    uint8_t bundle_hash[32];
    int64_t issued_at;
    int64_t expires_at;
    int32_t capabilities;
    int64_t revocation_epoch;
    uint8_t signature[64];
} nl_device_cert;

typedef struct {
    int has_cert; /* 0 = primario leido de una v2, sin certificado */
    nl_device_cert cert;
    nl_bundle bundle;
    char addresses[NL_MAX_ADDRESSES][NL_ADDRESS_MAX + 1];
    size_t address_count;
} nl_linked_device;

typedef struct {
    char alias[65];
    uint8_t account_key[32];
    int64_t issued_at;
    int64_t expires_at;
    int64_t generation;
    int64_t revocation_epoch;
    nl_linked_device devices[NL_MAX_DEVICES];
    size_t device_count;
    uint8_t signature[64];
} nl_account_card;

typedef struct {
    char name[65];
    char platform[33];
    nl_bundle bundle;
    char addresses[NL_MAX_ADDRESSES][NL_ADDRESS_MAX + 1];
    size_t address_count;
    uint8_t nonce[16];
    int64_t issued_at;
    int64_t expires_at;
    uint8_t signature[64];
} nl_pairing_request;

/* SHA-512("NEXUS/v3/device-bundle" || bundle)[:32], con prefijos
 * Wire, igual k DeviceCertificate.bundleHash. */
void nl_device_bundle_hash(const nl_bundle *bundle, uint8_t out[32]);

/* Como DeviceCertificate.isValidAt: no caducado, no emitido mas de
 * 5 minutos en el futuro i firma de la cuenta buena. */
int nl_device_cert_valid_at(const nl_device_cert *cert, int64_t now);

/* Emite el certificado firmado por la primaria: caduca a los 90
 * dias, capabilities = NL_DEVICE_CAP_MESSAGE, nombre recortado a
 * 64 (en blanco = "Dispositivo") i plataforma a 32. */
nl_status nl_device_cert_issue(nl_device_cert *cert,
                               const nl_identity *primary,
                               const uint8_t device_key[32],
                               const uint8_t device_id[16],
                               const char *name, const char *platform,
                               const nl_bundle *bundle, int64_t now,
                               int64_t revocation_epoch);
nl_status nl_device_cert_serialize(const nl_device_cert *cert,
                                   uint8_t *out, size_t cap,
                                   size_t *len);
/* Verifica firma i fechas como DeviceCertificate.fromBytes (la
 * vigencia en un instante concreto es nl_device_cert_valid_at). */
nl_status nl_device_cert_parse(nl_device_cert *cert,
                               const uint8_t *data, size_t len);

nl_status nl_linked_device_serialize(const nl_linked_device *device,
                                     uint8_t *out, size_t cap,
                                     size_t *len);
/* Como LinkedDevice.fromBytes: bundle autentico, direcciones
 * validas i, si ay certificado, k case con el bundle. */
nl_status nl_linked_device_parse(nl_linked_device *device,
                                 const uint8_t *data, size_t len);

/* El dispositivo cuya clave es la de la cuenta, o NULL si no ay. */
const nl_linked_device *nl_account_card_primary(const nl_account_card *card);
const nl_linked_device *nl_account_card_find(const nl_account_card *card,
                                             const uint8_t device_key[32]);

/* Emite la tarjeta v3 firmada por la primaria (1..5 dispositivos,
 * alias recortado a 64). No comprueba los certificados: eso lo
 * hace el parseo, igual k en Kotlin. */
nl_status nl_account_card_issue(nl_account_card *card,
                                const nl_identity *primary,
                                const char *alias,
                                const nl_linked_device *devices,
                                size_t device_count, int64_t issued_at,
                                int64_t expires_at, int64_t generation,
                                int64_t revocation_epoch);
nl_status nl_account_card_serialize(const nl_account_card *card,
                                    uint8_t *out, size_t cap,
                                    size_t *len);
/* Como AccountCard.fromBytes: firmas siempre (tarjeta, bundles i
 * certificados), un solo primario, claves sin repetir, epoca de
 * cada certificado igual a la de la tarjeta i certificado en
 * todos; la vigencia de los certificados solo si check_validity.
 * La caducidad de la tarjeta en si no se mira contra now, igual k
 * en Kotlin (solo k su vida no pase de 366 dias). */
nl_status nl_account_card_parse(nl_account_card *card,
                                const uint8_t *data, size_t len,
                                int64_t now, int check_validity);
/* nexus3: en Base64url sin relleno; NEXUS3: (qr) en Base45. */
nl_status nl_account_card_to_text(const nl_account_card *card, int qr,
                                  char *out, size_t cap);
/* Como AccountCard.fromAnyText, con vigencia exigida. */
nl_status nl_account_card_from_text(nl_account_card *card,
                                    const char *text, int64_t now);
int nl_account_card_is_text(const char *text);

/* Crea la solicitud firmada por la identidad del dispositivo:
 * nombre en blanco = "Ordenador", direcciones invalidas fuera i
 * sin repetir (maximo 8), caduca en 10 minutos. El nonce lo pone
 * el ke llama desde el CSPRNG. */
nl_status nl_pairing_request_create(nl_pairing_request *request,
                                    const nl_identity *device,
                                    const char *name,
                                    const char *platform,
                                    const nl_bundle *bundle,
                                    const char *const *addresses,
                                    size_t address_count, int64_t now,
                                    const uint8_t nonce[16]);
nl_status nl_pairing_request_serialize(const nl_pairing_request *request,
                                       uint8_t *out, size_t cap,
                                       size_t *len);
/* Como PairingRequest.fromBytes: firma, bundle autentico i usable
 * i solicitud vigente en now. */
nl_status nl_pairing_request_parse(nl_pairing_request *request,
                                   const uint8_t *data, size_t len,
                                   int64_t now);
/* nexuslink1: en Base64url sin relleno; NEXUSLINK1: (qr) Base45. */
nl_status nl_pairing_request_to_text(const nl_pairing_request *request,
                                     int qr, char *out, size_t cap);
nl_status nl_pairing_request_from_text(nl_pairing_request *request,
                                       const char *text, int64_t now);
int nl_pairing_is_request_text(const char *text);
int nl_pairing_is_response_text(const char *text);

/* Respuesta sellada como PairingResponse.seal/open.
 * coins = X25519 escalar efimero(32) || ML-KEM encaps coins(32)
 * || nonce Kalyna(64) = 128 bytes del CSPRNG del ke llama.
 * El texto de salida necesita asta NL_PAIRING_RESPONSE_TEXT_MAX
 * bytes con qr, menos sin el. */
nl_status nl_pairing_response_seal(const nl_pairing_request *request,
                                   const nl_device_cert *cert,
                                   const nl_account_card *card,
                                   const uint8_t coins[128], int qr,
                                   char *out, size_t cap);
/* Abre con las preclaves propias i el nonce esperado de la
 * solicitud; la tarjeta se parsea con vigencia exigida en now. */
nl_status nl_pairing_response_open(const char *text,
                                   const nl_prekeys *own_prekeys,
                                   const uint8_t expected_nonce[16],
                                   int64_t now,
                                   nl_device_cert *cert_out,
                                   nl_account_card *card_out);

#ifdef __cplusplus
}
#endif

#endif /* NEXUS_LITE_DEVICES_H */
