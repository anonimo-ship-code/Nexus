/* SPDX-License-Identifier: CC0-1.0
 * Identidad, bundle i tarjeta byte a byte como Kotlin. Todo parser
 * valida tamaños exactos antes de copiar nada a la estructura. */
#include "nexus_lite/card.h"
#include "nexus_lite/wire.h"

#include <string.h>

static const char HEX[] = "0123456789abcdef";

nl_status nl_identity_restore(nl_identity *identity,
                              const uint8_t id[NL_IDENTITY_ID_BYTES],
                              const uint8_t seed[NL_ED25519_SEED_BYTES])
{
    if (identity == NULL || id == NULL || seed == NULL)
        return NL_ERR_INVALID;
    memcpy(identity->id, id, NL_IDENTITY_ID_BYTES);
    memcpy(identity->seed, seed, NL_ED25519_SEED_BYTES);
    return nl_ed25519_public_from_seed(identity->public_key, seed);
}

nl_status nl_identity_from_random(nl_identity *identity,
                                  const uint8_t random48[48])
{
    if (random48 == NULL) return NL_ERR_INVALID;
    return nl_identity_restore(identity, random48,
                               random48 + NL_IDENTITY_ID_BYTES);
}

nl_status nl_identity_sign(const nl_identity *identity,
                           const uint8_t *message, size_t message_len,
                           uint8_t signature[NL_ED25519_SIGNATURE_BYTES])
{
    if (identity == NULL) return NL_ERR_INVALID;
    return nl_ed25519_sign(signature, identity->seed, message, message_len);
}

static int all_zero(const uint8_t *data, size_t len)
{
    size_t i;
    uint8_t acc = 0;
    for (i = 0; i < len; i++) acc |= data[i];
    return acc == 0;
}

int nl_identity_verify(const uint8_t public_key[NL_ED25519_PUBLIC_BYTES],
                       const uint8_t *message, size_t message_len,
                       const uint8_t signature[NL_ED25519_SIGNATURE_BYTES])
{
    if (public_key == NULL || signature == NULL) return 0;
    if (all_zero(public_key, NL_ED25519_PUBLIC_BYTES)) return 0;
    if (all_zero(signature, 32) || all_zero(signature + 32, 32)) return 0;
    return nl_ed25519_verify(public_key, message, message_len, signature) ==
           NL_OK;
}

void nl_contact_id(const uint8_t public_key[NL_ED25519_PUBLIC_BYTES],
                   char out[33])
{
    nl_sha512_ctx ctx;
    uint8_t digest[NL_SHA512_BYTES];
    size_t i;
    nl_sha512_init(&ctx);
    nl_sha512_update(&ctx, (const uint8_t *)"NEXUS-ID", 8);
    nl_sha512_update(&ctx, public_key, NL_ED25519_PUBLIC_BYTES);
    nl_sha512_final(&ctx, digest);
    for (i = 0; i < 16; i++) {
        out[i * 2] = HEX[digest[i] >> 4];
        out[i * 2 + 1] = HEX[digest[i] & 15];
    }
    out[32] = '\0';
}

void nl_fingerprint(const uint8_t public_key[NL_ED25519_PUBLIC_BYTES],
                    char out[72])
{
    nl_sha512_ctx ctx;
    uint8_t digest[NL_SHA512_BYTES];
    size_t i;
    size_t at = 0;
    nl_sha512_init(&ctx);
    nl_sha512_update(&ctx, (const uint8_t *)"NEXUS-FP-v1", 11);
    nl_sha512_update(&ctx, public_key, NL_ED25519_PUBLIC_BYTES);
    nl_sha512_final(&ctx, digest);
    for (i = 0; i < 30; i++) {
        if (i > 0 && (i * 2) % 5 == 0) out[at++] = ' ';
        /* grupos de 5 hex: el corte puede caer entre los dos hex de
         * un byte, igual k el chunked(5) de Kotlin sobre el hex. */
        out[at++] = HEX[digest[i] >> 4];
        if ((i * 2 + 1) % 5 == 0 && i != 29) out[at++] = ' ';
        out[at++] = HEX[digest[i] & 15];
    }
    out[at] = '\0';
}

/* ---- bundle de prekeys ---------------------------------------------- */

static nl_status bundle_signed_bytes(const nl_bundle *bundle, uint8_t *out,
                                     size_t out_cap, size_t *out_len)
{
    nl_wire_writer w;
    nl_wire_init(&w, out, out_cap);
    if (bundle->generation < 1) {
        nl_wire_text(&w, "NEXUS/v1/prekey");
        nl_wire_field(&w, bundle->identity_key, NL_ED25519_PUBLIC_BYTES);
        nl_wire_field(&w, bundle->kem_public, NL_MLKEM1024_PUBLIC_BYTES);
        nl_wire_field(&w, bundle->x25519_public, NL_X25519_BYTES);
    } else {
        nl_wire_text(&w, "NEXUS/v2/prekey");
        nl_wire_field(&w, bundle->identity_key, NL_ED25519_PUBLIC_BYTES);
        nl_wire_field(&w, bundle->kem_public, NL_MLKEM1024_PUBLIC_BYTES);
        nl_wire_field(&w, bundle->x25519_public, NL_X25519_BYTES);
        nl_wire_long(&w, bundle->generation);
        nl_wire_long(&w, bundle->issued_at);
        nl_wire_long(&w, bundle->expires_at);
        nl_wire_field(&w, bundle->bundle_id, NL_BUNDLE_ID_BYTES);
    }
    return nl_wire_finish(&w, out_len);
}

nl_status nl_prekeys_create(nl_prekeys *prekeys, const nl_identity *identity,
                            int64_t generation, int64_t now_millis,
                            const uint8_t coins[112])
{
    static uint8_t signed_bytes[2048];
    size_t signed_len = 0;
    nl_status status;
    if (prekeys == NULL || identity == NULL || coins == NULL ||
        generation < 1)
        return NL_ERR_INVALID;
    memset(prekeys, 0, sizeof(*prekeys));
    memcpy(prekeys->bundle.identity_key, identity->public_key,
           NL_ED25519_PUBLIC_BYTES);
    status = nl_mlkem1024_keypair_from_coins(
        prekeys->bundle.kem_public, prekeys->kem_private, coins);
    if (status != NL_OK) return status;
    memcpy(prekeys->x25519_private, coins + 64, NL_X25519_BYTES);
    status = nl_x25519_base(prekeys->bundle.x25519_public,
                            prekeys->x25519_private);
    if (status != NL_OK) return status;
    prekeys->bundle.generation = generation;
    prekeys->bundle.issued_at = now_millis;
    prekeys->bundle.expires_at = now_millis + NL_BUNDLE_LIFETIME_MILLIS;
    memcpy(prekeys->bundle.bundle_id, coins + 96, NL_BUNDLE_ID_BYTES);
    prekeys->created_at = now_millis;
    status = bundle_signed_bytes(&prekeys->bundle, signed_bytes,
                                 sizeof(signed_bytes), &signed_len);
    if (status != NL_OK) return status;
    return nl_identity_sign(identity, signed_bytes, signed_len,
                            prekeys->bundle.signature);
}

nl_status nl_bundle_serialize(const nl_bundle *bundle, uint8_t *out,
                              size_t out_cap, size_t *out_len)
{
    nl_wire_writer w;
    if (bundle == NULL) return NL_ERR_INVALID;
    nl_wire_init(&w, out, out_cap);
    nl_wire_field(&w, bundle->identity_key, NL_ED25519_PUBLIC_BYTES);
    nl_wire_field(&w, bundle->kem_public, NL_MLKEM1024_PUBLIC_BYTES);
    nl_wire_field(&w, bundle->x25519_public, NL_X25519_BYTES);
    if (bundle->generation >= 1) {
        nl_wire_long(&w, bundle->generation);
        nl_wire_long(&w, bundle->issued_at);
        nl_wire_long(&w, bundle->expires_at);
        nl_wire_field(&w, bundle->bundle_id, NL_BUNDLE_ID_BYTES);
    }
    nl_wire_field(&w, bundle->signature, NL_ED25519_SIGNATURE_BYTES);
    return nl_wire_finish(&w, out_len);
}

nl_status nl_bundle_parse(nl_bundle *bundle, const uint8_t *data, size_t len)
{
    nl_wire_field_view f[8];
    size_t count = 0;
    if (bundle == NULL ||
        nl_wire_split(data, len, f, 8, NL_MLKEM1024_PUBLIC_BYTES,
                      &count) != NL_OK)
        return NL_ERR_INVALID;
    memset(bundle, 0, sizeof(*bundle));
    if (count == 8) {
        if (f[0].len != 32 || f[1].len != NL_MLKEM1024_PUBLIC_BYTES ||
            f[2].len != 32 || f[3].len != 8 || f[4].len != 8 ||
            f[5].len != 8 || f[6].len != NL_BUNDLE_ID_BYTES ||
            f[7].len != NL_ED25519_SIGNATURE_BYTES)
            return NL_ERR_INVALID;
        memcpy(bundle->identity_key, f[0].data, 32);
        memcpy(bundle->kem_public, f[1].data, NL_MLKEM1024_PUBLIC_BYTES);
        memcpy(bundle->x25519_public, f[2].data, 32);
        bundle->generation = nl_wire_to_long(f[3].data);
        bundle->issued_at = nl_wire_to_long(f[4].data);
        bundle->expires_at = nl_wire_to_long(f[5].data);
        memcpy(bundle->bundle_id, f[6].data, NL_BUNDLE_ID_BYTES);
        memcpy(bundle->signature, f[7].data, NL_ED25519_SIGNATURE_BYTES);
        if (bundle->generation < 1 ||
            bundle->expires_at <= bundle->issued_at ||
            bundle->expires_at - bundle->issued_at >
                NL_BUNDLE_LIFETIME_MILLIS)
            return NL_ERR_INVALID;
        return NL_OK;
    }
    if (count != 4 || f[0].len != 32 ||
        f[1].len != NL_MLKEM1024_PUBLIC_BYTES || f[2].len != 32 ||
        f[3].len != NL_ED25519_SIGNATURE_BYTES)
        return NL_ERR_INVALID;
    memcpy(bundle->identity_key, f[0].data, 32);
    memcpy(bundle->kem_public, f[1].data, NL_MLKEM1024_PUBLIC_BYTES);
    memcpy(bundle->x25519_public, f[2].data, 32);
    memcpy(bundle->signature, f[3].data, NL_ED25519_SIGNATURE_BYTES);
    return NL_OK;
}

int nl_bundle_authentic(const nl_bundle *bundle)
{
    static uint8_t signed_bytes[2048];
    size_t signed_len = 0;
    if (bundle == NULL ||
        bundle_signed_bytes(bundle, signed_bytes, sizeof(signed_bytes),
                            &signed_len) != NL_OK)
        return 0;
    return nl_identity_verify(bundle->identity_key, signed_bytes, signed_len,
                              bundle->signature);
}

int nl_bundle_usable_at(const nl_bundle *bundle, int64_t now_millis)
{
    if (bundle == NULL || bundle->generation < 1) return 0;
    return bundle->issued_at <= now_millis + 5LL * 60 * 1000 &&
           bundle->expires_at > now_millis &&
           bundle->expires_at - bundle->issued_at >= 1 &&
           bundle->expires_at - bundle->issued_at <=
               NL_BUNDLE_LIFETIME_MILLIS;
}

nl_status nl_prekeys_serialize(const nl_prekeys *prekeys, uint8_t *out,
                               size_t out_cap, size_t *out_len)
{
    static uint8_t bundle_bytes[2048];
    size_t bundle_len = 0;
    nl_wire_writer w;
    nl_status status;
    if (prekeys == NULL) return NL_ERR_INVALID;
    status = nl_bundle_serialize(&prekeys->bundle, bundle_bytes,
                                 sizeof(bundle_bytes), &bundle_len);
    if (status != NL_OK) return status;
    nl_wire_init(&w, out, out_cap);
    nl_wire_field(&w, bundle_bytes, bundle_len);
    nl_wire_field(&w, prekeys->kem_private, NL_MLKEM1024_PRIVATE_BYTES);
    nl_wire_field(&w, prekeys->x25519_private, NL_X25519_BYTES);
    return nl_wire_finish(&w, out_len);
}

nl_status nl_prekeys_parse(nl_prekeys *prekeys, const uint8_t *data,
                           size_t len)
{
    nl_wire_field_view f[3];
    size_t count = 0;
    if (prekeys == NULL ||
        nl_wire_split(data, len, f, 3, NL_MLKEM1024_PRIVATE_BYTES,
                      &count) != NL_OK ||
        count != 3 || f[1].len != NL_MLKEM1024_PRIVATE_BYTES ||
        f[2].len != NL_X25519_BYTES)
        return NL_ERR_INVALID;
    memset(prekeys, 0, sizeof(*prekeys));
    if (nl_bundle_parse(&prekeys->bundle, f[0].data, f[0].len) != NL_OK)
        return NL_ERR_INVALID;
    memcpy(prekeys->kem_private, f[1].data, NL_MLKEM1024_PRIVATE_BYTES);
    memcpy(prekeys->x25519_private, f[2].data, NL_X25519_BYTES);
    return NL_OK;
}

/* ---- direcciones ----------------------------------------------------- */

static int parse_address(const char *text, const char **host, size_t *host_len,
                         long *port)
{
    const char *first;
    const char *last;
    const char *p;
    long value = 0;
    if (text == NULL) return 0;
    first = strchr(text, ':');
    last = strrchr(text, ':');
    if (first == NULL || last <= first) return 0;
    if (!((first - text == 3 && memcmp(text, "tcp", 3) == 0) ||
          (first - text == 5 && memcmp(text, "relay", 5) == 0)))
        return 0;
    if (last[1] == '\0') return 0;
    for (p = last + 1; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') return 0;
        value = value * 10 + (*p - '0');
        if (value > 65535) return 0;
    }
    if (value < 1) return 0;
    *host = first + 1;
    *host_len = (size_t)(last - (first + 1));
    *port = value;
    return 1;
}

int nl_address_valid(const char *text)
{
    const char *host;
    size_t host_len;
    long port;
    size_t i;
    if (text == NULL || strlen(text) > NL_ADDRESS_MAX) return 0;
    if (!parse_address(text, &host, &host_len, &port)) return 0;
    if (host_len == 0 || host_len > 253) return 0;
    if (host[0] == '.' || host[host_len - 1] == '.') return 0;
    for (i = 0; i < host_len; i++) {
        char c = host[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
        if (!ok) return 0;
        if (c == '.' && i + 1 < host_len && host[i + 1] == '.') return 0;
    }
    return 1;
}

int nl_address_private(const char *text)
{
    const char *host;
    size_t host_len;
    long port;
    char lower[NL_ADDRESS_MAX + 1];
    size_t i;
    int octets[4];
    int parts = 0;
    size_t start = 0;
    if (!parse_address(text, &host, &host_len, &port)) return 1;
    if (host_len > NL_ADDRESS_MAX) return 1;
    for (i = 0; i < host_len; i++) {
        char c = host[i];
        lower[i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
    }
    lower[host_len] = '\0';
    if (strcmp(lower, "localhost") == 0) return 1;
    if (host_len > 6 && strcmp(lower + host_len - 6, ".local") == 0) return 1;
    for (i = 0; i <= host_len; i++) {
        if (i == host_len || lower[i] == '.') {
            size_t j;
            long value = 0;
            if (parts >= 4 || i == start) return 0; /* nombre DNS */
            for (j = start; j < i; j++) {
                if (lower[j] < '0' || lower[j] > '9') return 0;
                value = value * 10 + (lower[j] - '0');
                if (value > 255) return 1;
            }
            octets[parts++] = (int)value;
            start = i + 1;
        }
    }
    if (parts != 4) return 0;
    {
        int a = octets[0];
        int b = octets[1];
        return a == 0 || a == 10 || a == 127 || a >= 224 ||
               (a == 172 && b >= 16 && b <= 31) ||
               (a == 192 && b == 168) || (a == 169 && b == 254) ||
               (a == 100 && b >= 64 && b <= 127) ||
               (a == 192 && b == 0) ||
               (a == 198 && (b == 18 || b == 19));
    }
}

/* ---- tarjeta --------------------------------------------------------- */

static void copy_alias(char out[NL_ALIAS_MAX + 1], const char *alias,
                       size_t alias_len)
{
    size_t n = alias_len > NL_ALIAS_MAX ? NL_ALIAS_MAX : alias_len;
    /* No partir un caracter UTF-8 por la mitad al truncar. */
    while (n > 0 && n < alias_len &&
           ((uint8_t)alias[n] & 0xc0) == 0x80)
        n--;
    memcpy(out, alias, n);
    out[n] = '\0';
}

static nl_status addresses_bytes(const nl_card *card, uint8_t *out,
                                 size_t out_cap, size_t *out_len)
{
    nl_wire_writer w;
    size_t i;
    nl_wire_init(&w, out, out_cap);
    for (i = 0; i < card->address_count; i++)
        nl_wire_text(&w, card->addresses[i]);
    return nl_wire_finish(&w, out_len);
}

static nl_status card_signed_bytes(const nl_card *card, uint8_t *out,
                                   size_t out_cap, size_t *out_len)
{
    static uint8_t bundle_bytes[2048];
    static uint8_t address_bytes[NL_MAX_ADDRESSES * (NL_ADDRESS_MAX + 4)];
    size_t bundle_len = 0;
    size_t address_len = 0;
    nl_wire_writer w;
    if (nl_bundle_serialize(&card->bundle, bundle_bytes,
                            sizeof(bundle_bytes), &bundle_len) != NL_OK ||
        addresses_bytes(card, address_bytes, sizeof(address_bytes),
                        &address_len) != NL_OK)
        return NL_ERR_INVALID;
    nl_wire_init(&w, out, out_cap);
    nl_wire_text(&w, "NEXUS/v2/card");
    nl_wire_byte(&w, 2);
    nl_wire_text(&w, card->alias);
    nl_wire_field(&w, bundle_bytes, bundle_len);
    nl_wire_field(&w, address_bytes, address_len);
    nl_wire_long(&w, card->issued_at);
    nl_wire_long(&w, card->expires_at);
    nl_wire_long(&w, card->generation);
    return nl_wire_finish(&w, out_len);
}

nl_status nl_card_issue(nl_card *card, const nl_identity *identity,
                        const char *alias, const nl_bundle *bundle,
                        const char *const *addresses, size_t address_count,
                        int64_t issued_at, int64_t expires_at,
                        int64_t generation)
{
    static uint8_t signed_bytes[4096];
    size_t signed_len = 0;
    size_t i;
    size_t j;
    if (card == NULL || identity == NULL || alias == NULL ||
        bundle == NULL || generation < 1 || expires_at <= issued_at)
        return NL_ERR_INVALID;
    memset(card, 0, sizeof(*card));
    copy_alias(card->alias, alias, strlen(alias));
    card->bundle = *bundle;
    card->version = 2;
    card->issued_at = issued_at;
    card->expires_at = expires_at;
    card->generation = generation;
    for (i = 0; i < address_count && card->address_count < NL_MAX_ADDRESSES;
         i++) {
        int duplicate = 0;
        if (!nl_address_valid(addresses[i])) continue;
        for (j = 0; j < card->address_count; j++) {
            if (strcmp(card->addresses[j], addresses[i]) == 0)
                duplicate = 1;
        }
        if (duplicate) continue;
        memcpy(card->addresses[card->address_count], addresses[i],
               strlen(addresses[i]) + 1);
        card->address_count++;
    }
    if (card_signed_bytes(card, signed_bytes, sizeof(signed_bytes),
                          &signed_len) != NL_OK)
        return NL_ERR_INVALID;
    return nl_identity_sign(identity, signed_bytes, signed_len,
                            card->signature);
}

nl_status nl_card_serialize(const nl_card *card, uint8_t *out,
                            size_t out_cap, size_t *out_len)
{
    static uint8_t bundle_bytes[2048];
    static uint8_t address_bytes[NL_MAX_ADDRESSES * (NL_ADDRESS_MAX + 4)];
    size_t bundle_len = 0;
    size_t address_len = 0;
    nl_wire_writer w;
    if (card == NULL ||
        nl_bundle_serialize(&card->bundle, bundle_bytes,
                            sizeof(bundle_bytes), &bundle_len) != NL_OK ||
        addresses_bytes(card, address_bytes, sizeof(address_bytes),
                        &address_len) != NL_OK)
        return NL_ERR_INVALID;
    nl_wire_init(&w, out, out_cap);
    if (card->version >= 2) {
        nl_wire_byte(&w, 2);
        nl_wire_text(&w, card->alias);
        nl_wire_field(&w, bundle_bytes, bundle_len);
        nl_wire_field(&w, address_bytes, address_len);
        nl_wire_long(&w, card->issued_at);
        nl_wire_long(&w, card->expires_at);
        nl_wire_long(&w, card->generation);
        nl_wire_field(&w, card->signature, NL_ED25519_SIGNATURE_BYTES);
    } else {
        nl_wire_text(&w, card->alias);
        nl_wire_field(&w, bundle_bytes, bundle_len);
        nl_wire_field(&w, address_bytes, address_len);
    }
    return nl_wire_finish(&w, out_len);
}

static nl_status parse_addresses(nl_card *card, const uint8_t *data,
                                 size_t len)
{
    nl_wire_field_view f[NL_MAX_ADDRESSES];
    size_t count = 0;
    size_t i;
    if (nl_wire_split(data, len, f, NL_MAX_ADDRESSES, NL_ADDRESS_MAX,
                      &count) != NL_OK)
        return NL_ERR_INVALID;
    card->address_count = count;
    for (i = 0; i < count; i++) {
        memcpy(card->addresses[i], f[i].data, f[i].len);
        card->addresses[i][f[i].len] = '\0';
        if (!nl_address_valid(card->addresses[i])) return NL_ERR_INVALID;
    }
    return NL_OK;
}

nl_status nl_card_parse(nl_card *card, const uint8_t *data, size_t len)
{
    nl_wire_field_view f[8];
    size_t count = 0;
    if (card == NULL ||
        nl_wire_split(data, len, f, 8, 8192, &count) != NL_OK)
        return NL_ERR_INVALID;
    memset(card, 0, sizeof(*card));
    if (count == 8 && f[0].len == 1 && f[0].data[0] == 2) {
        static uint8_t signed_bytes[4096];
        size_t signed_len = 0;
        if (f[4].len != 8 || f[5].len != 8 || f[6].len != 8 ||
            f[7].len != NL_ED25519_SIGNATURE_BYTES)
            return NL_ERR_INVALID;
        copy_alias(card->alias, (const char *)f[1].data, f[1].len);
        if (nl_bundle_parse(&card->bundle, f[2].data, f[2].len) != NL_OK ||
            parse_addresses(card, f[3].data, f[3].len) != NL_OK)
            return NL_ERR_INVALID;
        card->version = 2;
        card->issued_at = nl_wire_to_long(f[4].data);
        card->expires_at = nl_wire_to_long(f[5].data);
        card->generation = nl_wire_to_long(f[6].data);
        memcpy(card->signature, f[7].data, NL_ED25519_SIGNATURE_BYTES);
        if (card->generation < 1 || card->expires_at <= card->issued_at ||
            card->expires_at - card->issued_at >
                366LL * 24 * 3600 * 1000)
            return NL_ERR_INVALID;
        if (!nl_bundle_authentic(&card->bundle)) return NL_ERR_AUTH;
        if (card_signed_bytes(card, signed_bytes, sizeof(signed_bytes),
                              &signed_len) != NL_OK ||
            !nl_identity_verify(card->bundle.identity_key, signed_bytes,
                                signed_len, card->signature))
            return NL_ERR_AUTH;
        return NL_OK;
    }
    if (count != 3) return NL_ERR_INVALID;
    copy_alias(card->alias, (const char *)f[0].data, f[0].len);
    if (nl_bundle_parse(&card->bundle, f[1].data, f[1].len) != NL_OK ||
        parse_addresses(card, f[2].data, f[2].len) != NL_OK)
        return NL_ERR_INVALID;
    card->version = 1;
    if (!nl_bundle_authentic(&card->bundle)) return NL_ERR_AUTH;
    return NL_OK;
}

/* ---- texto: Base64url sin relleno i Base45 (RFC 9285) ---------------- */

static const char B64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
static const char B45[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

static nl_status base64url_encode(const uint8_t *data, size_t len,
                                  char *out, size_t out_cap)
{
    size_t i = 0;
    size_t at = 0;
    while (i + 3 <= len) {
        uint32_t n = ((uint32_t)data[i] << 16) |
                     ((uint32_t)data[i + 1] << 8) | data[i + 2];
        if (at + 5 > out_cap) return NL_ERR_INVALID;
        out[at++] = B64[(n >> 18) & 63];
        out[at++] = B64[(n >> 12) & 63];
        out[at++] = B64[(n >> 6) & 63];
        out[at++] = B64[n & 63];
        i += 3;
    }
    if (len - i == 1) {
        uint32_t n = (uint32_t)data[i] << 16;
        if (at + 3 > out_cap) return NL_ERR_INVALID;
        out[at++] = B64[(n >> 18) & 63];
        out[at++] = B64[(n >> 12) & 63];
    } else if (len - i == 2) {
        uint32_t n = ((uint32_t)data[i] << 16) |
                     ((uint32_t)data[i + 1] << 8);
        if (at + 4 > out_cap) return NL_ERR_INVALID;
        out[at++] = B64[(n >> 18) & 63];
        out[at++] = B64[(n >> 12) & 63];
        out[at++] = B64[(n >> 6) & 63];
    }
    if (at + 1 > out_cap) return NL_ERR_INVALID;
    out[at] = '\0';
    return NL_OK;
}

static int base64_value(char c)
{
    const char *hit = strchr(B64, c);
    return hit == NULL ? -1 : (int)(hit - B64);
}

static nl_status base64url_decode(const char *text, uint8_t *out,
                                  size_t out_cap, size_t *out_len)
{
    size_t len = strlen(text);
    size_t i = 0;
    size_t at = 0;
    if (len % 4 == 1) return NL_ERR_INVALID;
    while (i + 4 <= len) {
        int a = base64_value(text[i]);
        int b = base64_value(text[i + 1]);
        int c = base64_value(text[i + 2]);
        int d = base64_value(text[i + 3]);
        uint32_t n;
        if (a < 0 || b < 0 || c < 0 || d < 0 || at + 3 > out_cap)
            return NL_ERR_INVALID;
        n = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
            ((uint32_t)c << 6) | (uint32_t)d;
        out[at++] = (uint8_t)(n >> 16);
        out[at++] = (uint8_t)(n >> 8);
        out[at++] = (uint8_t)n;
        i += 4;
    }
    if (len - i == 2) {
        int a = base64_value(text[i]);
        int b = base64_value(text[i + 1]);
        if (a < 0 || b < 0 || at + 1 > out_cap) return NL_ERR_INVALID;
        out[at++] = (uint8_t)(((uint32_t)a << 2) | ((uint32_t)b >> 4));
    } else if (len - i == 3) {
        int a = base64_value(text[i]);
        int b = base64_value(text[i + 1]);
        int c = base64_value(text[i + 2]);
        uint32_t n;
        if (a < 0 || b < 0 || c < 0 || at + 2 > out_cap)
            return NL_ERR_INVALID;
        n = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6);
        out[at++] = (uint8_t)(n >> 16);
        out[at++] = (uint8_t)(n >> 8);
    }
    *out_len = at;
    return NL_OK;
}

static nl_status base45_encode(const uint8_t *data, size_t len,
                               char *out, size_t out_cap)
{
    size_t i = 0;
    size_t at = 0;
    while (i + 2 <= len) {
        unsigned n = ((unsigned)data[i] << 8) | data[i + 1];
        if (at + 4 > out_cap) return NL_ERR_INVALID;
        out[at++] = B45[n % 45];
        out[at++] = B45[(n / 45) % 45];
        out[at++] = B45[n / 2025];
        i += 2;
    }
    if (i < len) {
        if (at + 3 > out_cap) return NL_ERR_INVALID;
        out[at++] = B45[data[i] % 45];
        out[at++] = B45[data[i] / 45];
    }
    if (at + 1 > out_cap) return NL_ERR_INVALID;
    out[at] = '\0';
    return NL_OK;
}

static int base45_value(char c)
{
    const char *hit = strchr(B45, c);
    return hit == NULL ? -1 : (int)(hit - B45);
}

static nl_status base45_decode(const char *text, uint8_t *out,
                               size_t out_cap, size_t *out_len)
{
    size_t len = strlen(text);
    size_t i = 0;
    size_t at = 0;
    if (len % 3 == 1) return NL_ERR_INVALID;
    while (i + 3 <= len) {
        int a = base45_value(text[i]);
        int b = base45_value(text[i + 1]);
        int c = base45_value(text[i + 2]);
        unsigned n;
        if (a < 0 || b < 0 || c < 0 || at + 2 > out_cap)
            return NL_ERR_INVALID;
        n = (unsigned)a + (unsigned)b * 45u + (unsigned)c * 2025u;
        if (n > 0xffffu) return NL_ERR_INVALID;
        out[at++] = (uint8_t)(n >> 8);
        out[at++] = (uint8_t)n;
        i += 3;
    }
    if (i < len) {
        int a = base45_value(text[i]);
        int b = base45_value(text[i + 1]);
        unsigned n;
        if (a < 0 || b < 0 || at + 1 > out_cap) return NL_ERR_INVALID;
        n = (unsigned)a + (unsigned)b * 45u;
        if (n > 0xffu) return NL_ERR_INVALID;
        out[at++] = (uint8_t)n;
    }
    *out_len = at;
    return NL_OK;
}

nl_status nl_card_to_text(const nl_card *card, int qr, char *out,
                          size_t out_cap)
{
    static uint8_t bytes[NL_CARD_BYTES_MAX];
    size_t len = 0;
    const char *prefix;
    size_t prefix_len;
    if (card == NULL || out == NULL) return NL_ERR_INVALID;
    if (nl_card_serialize(card, bytes, sizeof(bytes), &len) != NL_OK)
        return NL_ERR_INVALID;
    prefix = qr ? (card->version >= 2 ? "NEXUS2:" : "NEXUS1:")
                : (card->version >= 2 ? "nexus2:" : "nexus1:");
    prefix_len = strlen(prefix);
    if (prefix_len + 1 > out_cap) return NL_ERR_INVALID;
    memcpy(out, prefix, prefix_len);
    if (qr)
        return base45_encode(bytes, len, out + prefix_len,
                             out_cap - prefix_len);
    return base64url_encode(bytes, len, out + prefix_len,
                            out_cap - prefix_len);
}

nl_status nl_card_from_text(nl_card *card, const char *text)
{
    static uint8_t bytes[NL_CARD_BYTES_MAX];
    static char clean[NL_CARD_TEXT_MAX];
    size_t len = 0;
    size_t at = 0;
    size_t i;
    int qr = 0;
    const char *body;
    if (card == NULL || text == NULL) return NL_ERR_INVALID;
    /* Base45 lleva espacios con significado: solo se recorta el
     * principio i el final. En Base64url se quita todo el blanco,
     * como ContactCard.fromText. */
    while (*text == ' ' || *text == '\t' || *text == '\n' || *text == '\r')
        text++;
    if (strncmp(text, "NEXUS2:", 7) == 0 || strncmp(text, "NEXUS1:", 7) == 0) {
        qr = 1;
        body = text + 7;
        if (strlen(body) >= sizeof(clean)) return NL_ERR_INVALID;
        memcpy(clean, body, strlen(body) + 1);
        body = clean;
        at = strlen(clean);
        while (at > 0 && (clean[at - 1] == '\n' || clean[at - 1] == '\r' ||
                          clean[at - 1] == '\t'))
            clean[--at] = '\0';
        /* Un espacio final de Base45 es dato; si el recorte de la
         * terminal se lo comio, el parseo de la tarjeta lo dira. */
    } else {
        for (i = 0; text[i] != '\0'; i++) {
            if (text[i] == ' ' || text[i] == '\t' || text[i] == '\n' ||
                text[i] == '\r')
                continue;
            if (at + 1 >= sizeof(clean)) return NL_ERR_INVALID;
            clean[at++] = text[i];
        }
        clean[at] = '\0';
        if (strncmp(clean, "nexus2:", 7) != 0 &&
            strncmp(clean, "nexus1:", 7) != 0)
            return NL_ERR_INVALID;
        body = clean + 7;
    }
    if (qr) {
        if (base45_decode(body, bytes, sizeof(bytes), &len) != NL_OK)
            return NL_ERR_INVALID;
    } else {
        if (base64url_decode(body, bytes, sizeof(bytes), &len) != NL_OK)
            return NL_ERR_INVALID;
    }
    return nl_card_parse(card, bytes, len);
}
