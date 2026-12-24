/* SPDX-License-Identifier: CC0-1.0
 * Tests L2a: etiquetas, clave efimera i el cliente del rele v3 contra
 * un transporte falso k verifica las firmas como RelayServer.kt.
 * La interoperabilidad por socket contra una implementacion
 * independiente del servidor va en tools/interop_relay.py (CI). */
#include <stdio.h>
#include <string.h>

#include "nexus_lite/relay.h"

static int failures = 0;

#define CHECK(cond, name)                                                  \
    do {                                                                   \
        if (!(cond)) {                                                     \
            printf("FALLO %s linea %d\n", name, __LINE__);                 \
            failures++;                                                    \
        }                                                                  \
    } while (0)

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static size_t wire_field(uint8_t *out, const uint8_t *data, size_t len)
{
    put_u32(out, (uint32_t)len);
    if (len > 0) memcpy(out + 4, data, len);
    return 4 + len;
}

/* Rele falso minimo: guarda un blob i exige firmas validas del claim. */
typedef struct {
    uint8_t blob[64];
    size_t blob_len;
    uint8_t owner[NL_ED25519_PUBLIC_BYTES];
    int claimed;
    int deleted;
} fake_relay;

static int fake_call(void *ctx, const nl_relay_addr *addr,
                     const uint8_t *request, size_t request_len,
                     uint8_t *reply, size_t reply_cap, size_t *reply_len)
{
    fake_relay *fake = (fake_relay *)ctx;
    uint8_t signed_data[1024];
    size_t sat = 0;
    (void)addr;
    if (request_len < 17 || reply_cap < 1) return -1;

    if (request[0] == 1) { /* PUT */
        if (request_len < 21) return -1;
        fake->blob_len = request_len - 21;
        if (fake->blob_len > sizeof(fake->blob)) return -1;
        memcpy(fake->blob, request + 21, fake->blob_len);
        reply[0] = 0;
        *reply_len = 1;
        return 0;
    }
    if (request[0] == 7) { /* CLAIM: tag owner expiry relayId sig */
        size_t relay_id_len;
        if (request_len < 17 + 32 + 8 + 1 + 64) return -1;
        relay_id_len = request[17 + 32 + 8];
        if (request_len != 17 + 32 + 8 + 1 + relay_id_len + 64) return -1;
        memcpy(fake->owner, request + 17, 32);
        sat += wire_field(signed_data + sat,
                          (const uint8_t *)"NEXUS/v3/relay-claim", 20);
        sat += wire_field(signed_data + sat, request + 1, 16);
        sat += wire_field(signed_data + sat, request + 17, 32);
        sat += wire_field(signed_data + sat, request + 49, 8);
        sat += wire_field(signed_data + sat, request + 58, relay_id_len);
        if (nl_ed25519_verify(fake->owner, signed_data, sat,
                              request + 58 + relay_id_len) != NL_OK) {
            reply[0] = 1;
            *reply_len = 1;
            return 0;
        }
        fake->claimed = 1;
        reply[0] = 0;
        *reply_len = 1;
        return 0;
    }
    if (request[0] == 8) { /* FETCH2 */
        size_t relay_id_len;
        size_t at = 0;
        uint8_t entry[128];
        size_t eat = 0;
        uint8_t seq[8] = {0, 0, 0, 0, 0, 0, 0, 7};
        uint8_t has_more = 0;
        if (!fake->claimed || request_len < 17 + 8 + 4 + 8 + 16 + 1 + 64)
            return -1;
        relay_id_len = request[17 + 8 + 4 + 8 + 16];
        if (request_len != 17 + 8 + 4 + 8 + 16 + 1 + relay_id_len + 64)
            return -1;
        sat += wire_field(signed_data + sat,
                          (const uint8_t *)"NEXUS/v3/relay-fetch", 20);
        sat += wire_field(signed_data + sat, request + 1, 16);
        sat += wire_field(signed_data + sat, request + 17, 8);
        sat += wire_field(signed_data + sat, request + 25, 4);
        sat += wire_field(signed_data + sat, request + 29, 8);
        sat += wire_field(signed_data + sat, request + 37, 16);
        sat += wire_field(signed_data + sat, request + 54, relay_id_len);
        if (nl_ed25519_verify(fake->owner, signed_data, sat,
                              request + 54 + relay_id_len) != NL_OK) {
            reply[0] = 1;
            *reply_len = 1;
            return 0;
        }
        reply[at++] = 0;
        at += wire_field(reply + at, seq, 8);
        at += wire_field(reply + at, &has_more, 1);
        if (!fake->deleted && fake->blob_len > 0) {
            eat += wire_field(entry + eat, seq, 8);
            eat += wire_field(entry + eat, fake->blob, fake->blob_len);
            at += wire_field(reply + at, entry, eat);
        }
        *reply_len = at;
        return 0;
    }
    if (request[0] == 9) { /* DELETE2 */
        size_t relay_id_len;
        size_t count;
        size_t i;
        if (!fake->claimed || request_len < 17 + 8 + 16 + 1 + 2 + 64)
            return -1;
        relay_id_len = request[17 + 8 + 16];
        count = ((size_t)request[17 + 8 + 16 + 1 + relay_id_len] << 8) |
                request[17 + 8 + 16 + 2 + relay_id_len];
        if (request_len !=
            17 + 8 + 16 + 1 + relay_id_len + 2 + count * 8 + 64)
            return -1;
        sat += wire_field(signed_data + sat,
                          (const uint8_t *)"NEXUS/v3/relay-delete", 21);
        sat += wire_field(signed_data + sat, request + 1, 16);
        sat += wire_field(signed_data + sat, request + 17, 8);
        sat += wire_field(signed_data + sat, request + 25, 16);
        sat += wire_field(signed_data + sat, request + 42, relay_id_len);
        for (i = 0; i < count; i++)
            sat += wire_field(signed_data + sat,
                              request + 44 + relay_id_len + i * 8, 8);
        if (nl_ed25519_verify(
                fake->owner, signed_data, sat,
                request + 44 + relay_id_len + count * 8) != NL_OK) {
            reply[0] = 1;
            *reply_len = 1;
            return 0;
        }
        fake->deleted = 1;
        reply[0] = 0;
        put_u32(reply + 1, 1);
        *reply_len = 5;
        return 0;
    }
    reply[0] = 1; /* v2 i demas: rechazado, como el servidor */
    *reply_len = 1;
    return 0;
}

int main(void)
{
    nl_relay_addr addr;
    uint8_t identity_seed[NL_ED25519_SEED_BYTES];
    uint8_t identity_public[NL_ED25519_PUBLIC_BYTES];
    uint8_t claim_seed[NL_ED25519_SEED_BYTES];
    uint8_t claim_public[NL_ED25519_PUBLIC_BYTES];
    uint8_t claim_seed2[NL_ED25519_SEED_BYTES];
    uint8_t claim_public2[NL_ED25519_PUBLIC_BYTES];
    uint8_t tag[NL_TAG_BYTES];
    uint8_t tag_next_day[NL_TAG_BYTES];
    uint8_t session_tag[NL_TAG_BYTES];
    uint8_t nonce[16];
    static uint8_t reply[NL_MAX_REPLY_BYTES];
    size_t reply_len = 0;
    nl_relay_page page;
    fake_relay fake;
    const uint8_t blob[] = "frame-cifrado-de-prueba";
    int64_t now = 1798000000000LL;
    size_t i;

    for (i = 0; i < sizeof(identity_seed); i++)
        identity_seed[i] = (uint8_t)(i + 1);
    memset(nonce, 0xA5, sizeof(nonce));
    memset(&fake, 0, sizeof(fake));

    CHECK(nl_relay_parse_addr("relay:127.0.0.1:9000", &addr) == NL_OK,
          "parse addr");
    CHECK(strcmp(addr.relay_id, "127.0.0.1:9000") == 0, "relay id");
    CHECK(nl_relay_parse_addr("tcp:127.0.0.1:9000", &addr) != NL_OK,
          "tcp no es rele");
    CHECK(nl_relay_parse_addr("relay:127.0.0.1:0", &addr) != NL_OK,
          "puerto cero");
    nl_relay_parse_addr("relay:127.0.0.1:9000", &addr);

    CHECK(nl_ed25519_public_from_seed(identity_public, identity_seed) ==
              NL_OK,
          "identidad");
    CHECK(nl_inbox_tag(identity_public, now, tag) == NL_OK, "inbox tag");
    CHECK(nl_inbox_tag(identity_public, now + 86400000LL, tag_next_day) ==
              NL_OK,
          "inbox tag manana");
    CHECK(memcmp(tag, tag_next_day, NL_TAG_BYTES) != 0, "la etiqueta rota");
    CHECK(nl_session_mailbox_tag(identity_seed, 32, 'r', now, session_tag) ==
              NL_OK,
          "session tag");
    CHECK(memcmp(tag, session_tag, NL_TAG_BYTES) != 0,
          "inbox i sesion no se mezclan");

    /* La clave efimera no es la identidad ni se repite entre buzones. */
    CHECK(nl_relay_claim_seed(identity_seed, tag, claim_seed, claim_public) ==
              NL_OK,
          "claim seed");
    CHECK(memcmp(claim_public, identity_public, 32) != 0,
          "claim no es identidad");
    CHECK(nl_relay_claim_seed(identity_seed, tag_next_day, claim_seed2,
                              claim_public2) == NL_OK,
          "claim seed otro dia");
    CHECK(memcmp(claim_public, claim_public2, 32) != 0,
          "claim no enlaza dias");

    CHECK(nl_relay_put(fake_call, &fake, &addr, tag, 3600, blob,
                       sizeof(blob) - 1) == NL_OK,
          "put");
    CHECK(nl_relay_claim(fake_call, &fake, &addr, tag, claim_seed,
                         now + 48LL * 3600 * 1000) == NL_OK,
          "claim firmado");
    CHECK(nl_relay_fetch2(fake_call, &fake, &addr, tag, claim_seed, 0, now,
                          nonce, reply, sizeof(reply), &reply_len,
                          &page) == NL_OK,
          "fetch2 firmado");
    CHECK(page.count == 1 && page.cursor == 7 && !page.has_more, "pagina");
    {
        uint64_t seq = 0;
        const uint8_t *data = NULL;
        size_t len = 0;
        CHECK(nl_relay_page_blob(reply, reply_len, 0, &seq, &data, &len) ==
                  NL_OK,
              "blob de la pagina");
        CHECK(seq == 7 && len == sizeof(blob) - 1 &&
                  memcmp(data, blob, len) == 0,
              "blob intacto");
    }
    {
        uint64_t seqs[1] = {7};
        int32_t deleted = 0;
        nonce[0] ^= 1; /* nonce nuevo: el servidor rechaza repetidos */
        CHECK(nl_relay_delete2(fake_call, &fake, &addr, tag, claim_seed, seqs,
                               1, now, nonce, &deleted) == NL_OK,
              "delete2 firmado");
        CHECK(deleted == 1, "borrado uno");
    }
    /* Con la clave de otro buzon, el rele falso rechaza la firma. */
    nonce[0] ^= 1;
    CHECK(nl_relay_fetch2(fake_call, &fake, &addr, tag, claim_seed2, 0, now,
                          nonce, reply, sizeof(reply), &reply_len,
                          &page) != NL_OK,
          "clave ajena rechazada");

    if (failures == 0) printf("test_relay OK\n");
    return failures == 0 ? 0 : 1;
}
