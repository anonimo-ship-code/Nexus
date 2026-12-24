/* SPDX-License-Identifier: CC0-1.0
 * Identidad, prekeys i tarjeta de contacto Lite (fase L2b1), byte a
 * byte como Identity.kt, Handshake.kt (PrekeyBundle) i Models.kt
 * (ContactCard) de Android:
 *  - identidad: id aleatorio de 16 bytes + seed Ed25519.
 *  - bundle v2 firmado: identidad, ML-KEM-1024, X25519, generacion,
 *    emision, caducidad (maximo 14 dias) i id de bundle, todo dentro
 *    de la firma "NEXUS/v2/prekey". El v1 se parsea para migrar pero
 *    nunca es usable para sesiones nuevas, igual k en Android.
 *  - tarjeta v2 firmada entera ("NEXUS/v2/card", nexus2:/NEXUS2:) i
 *    v1 legada (nexus1:/NEXUS1:, solo autentica el bundle).
 * La tarjeta v3 de dispositivos vinculados llega con el vinculado
 * Lite (L3); aqui una v3 se rechaza como no reconocida, no se
 * parsea a medias.
 * Sin asignacion dinamica: estructuras fijas, aleatoriedad puesta
 * por el ke llama desde el CSPRNG de la plataforma. */
#ifndef NEXUS_LITE_CARD_H
#define NEXUS_LITE_CARD_H

#include <stddef.h>
#include <stdint.h>
#include "nexus_lite/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NL_IDENTITY_ID_BYTES 16u
#define NL_BUNDLE_ID_BYTES 16u
#define NL_ALIAS_MAX 64u
#define NL_MAX_ADDRESSES 8u
#define NL_ADDRESS_MAX 128u
#define NL_CARD_BYTES_MAX 8192u
#define NL_CARD_TEXT_MAX 12288u
#define NL_BUNDLE_LIFETIME_MILLIS (14LL * 24 * 3600 * 1000)
#define NL_CARD_LIFETIME_MILLIS (30LL * 24 * 3600 * 1000)

typedef struct {
    uint8_t id[NL_IDENTITY_ID_BYTES];
    uint8_t seed[NL_ED25519_SEED_BYTES];
    uint8_t public_key[NL_ED25519_PUBLIC_BYTES];
} nl_identity;

/* random48 = id(16) || seed(32), del CSPRNG de la plataforma. */
nl_status nl_identity_from_random(nl_identity *identity,
                                  const uint8_t random48[48]);
nl_status nl_identity_restore(nl_identity *identity,
                              const uint8_t id[NL_IDENTITY_ID_BYTES],
                              const uint8_t seed[NL_ED25519_SEED_BYTES]);
nl_status nl_identity_sign(const nl_identity *identity,
                           const uint8_t *message, size_t message_len,
                           uint8_t signature[NL_ED25519_SIGNATURE_BYTES]);

/* Verificacion como IdentityVerifier.kt: clave o firma nulas fuera. */
int nl_identity_verify(const uint8_t public_key[NL_ED25519_PUBLIC_BYTES],
                       const uint8_t *message, size_t message_len,
                       const uint8_t signature[NL_ED25519_SIGNATURE_BYTES]);

/* id de contacto: hex de SHA-512("NEXUS-ID" || clave)[:16], 32 hex. */
void nl_contact_id(const uint8_t public_key[NL_ED25519_PUBLIC_BYTES],
                   char out[33]);
/* Huella: 12 grupos de 5 hex de SHA-512("NEXUS-FP-v1" || clave)[:30]. */
void nl_fingerprint(const uint8_t public_key[NL_ED25519_PUBLIC_BYTES],
                    char out[72]);

typedef struct {
    uint8_t identity_key[NL_ED25519_PUBLIC_BYTES];
    uint8_t kem_public[NL_MLKEM1024_PUBLIC_BYTES];
    uint8_t x25519_public[NL_X25519_BYTES];
    uint8_t signature[NL_ED25519_SIGNATURE_BYTES];
    int64_t generation; /* 0 = bundle v1 legado */
    int64_t issued_at;
    int64_t expires_at;
    uint8_t bundle_id[NL_BUNDLE_ID_BYTES];
} nl_bundle;

typedef struct {
    nl_bundle bundle;
    uint8_t kem_private[NL_MLKEM1024_PRIVATE_BYTES];
    uint8_t x25519_private[NL_X25519_BYTES];
    int64_t created_at;
    int64_t delete_after;
} nl_prekeys;

/* coins = ML-KEM keygen(64) || X25519 scalar(32) || bundle id(16). */
nl_status nl_prekeys_create(nl_prekeys *prekeys, const nl_identity *identity,
                            int64_t generation, int64_t now_millis,
                            const uint8_t coins[112]);
nl_status nl_bundle_serialize(const nl_bundle *bundle, uint8_t *out,
                              size_t out_cap, size_t *out_len);
nl_status nl_bundle_parse(nl_bundle *bundle, const uint8_t *data, size_t len);
int nl_bundle_authentic(const nl_bundle *bundle);
int nl_bundle_usable_at(const nl_bundle *bundle, int64_t now_millis);

/* LocalPrekeys.toBytes / fromBytes de Handshake.kt. */
nl_status nl_prekeys_serialize(const nl_prekeys *prekeys, uint8_t *out,
                               size_t out_cap, size_t *out_len);
nl_status nl_prekeys_parse(nl_prekeys *prekeys, const uint8_t *data,
                           size_t len);

typedef struct {
    char alias[NL_ALIAS_MAX + 1];
    nl_bundle bundle;
    char addresses[NL_MAX_ADDRESSES][NL_ADDRESS_MAX + 1];
    size_t address_count;
    int version; /* 2 firmada, 1 legada */
    int64_t issued_at;
    int64_t expires_at;
    int64_t generation;
    uint8_t signature[NL_ED25519_SIGNATURE_BYTES];
} nl_card;

/* Emite tarjeta v2 firmada. Direcciones invalidas se descartan i se
 * deduplican, como ContactCard.issue; maximo 8. */
nl_status nl_card_issue(nl_card *card, const nl_identity *identity,
                        const char *alias, const nl_bundle *bundle,
                        const char *const *addresses, size_t address_count,
                        int64_t issued_at, int64_t expires_at,
                        int64_t generation);
nl_status nl_card_serialize(const nl_card *card, uint8_t *out,
                            size_t out_cap, size_t *out_len);
/* Parsea i verifica firmas (tarjeta v2 entera i bundle siempre). */
nl_status nl_card_parse(nl_card *card, const uint8_t *data, size_t len);
/* nexus2:/nexus1: en Base64url sin relleno; NEXUS2:/NEXUS1: en Base45. */
nl_status nl_card_to_text(const nl_card *card, int qr, char *out,
                          size_t out_cap);
nl_status nl_card_from_text(nl_card *card, const char *text);

/* tcp:host:puerto o relay:host:puerto, host normal, puerto 1..65535. */
int nl_address_valid(const char *text);
/* Loopback/privada/link-local/CGNAT/multicast: importar pide ok. */
int nl_address_private(const char *text);

#ifdef __cplusplus
}
#endif

#endif /* NEXUS_LITE_CARD_H */
