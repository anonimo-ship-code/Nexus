/* SPDX-License-Identifier: CC0-1.0
 * Tests L2b2 de sesion: dos identidades con coins fijos, iniciacion
 * sellada, paketes ida i vuelta, replay, salto de contador,
 * export/restore, ratchet completo oferta/aceptacion/confirmacion/
 * ack i manipulados k no mueven el estado. Sin red; la aleatoriedad
 * interna de la sesion es del CSPRNG, los coins fijos son solo de
 * identidad i prekeys para k el escenario sea siempre el mismo. */
#include <stdio.h>
#include <string.h>

#include "nexus_lite/session.h"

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

/* Sesiones i bufferes estaticos: la sesion ronda 19 KB i en la pila
 * no tiene k estar. */
static nl_identity alice_id;
static nl_identity bob_id;
static nl_prekeys alice_prekeys;
static nl_prekeys bob_prekeys;
static nl_session alice;
static nl_session bob;
static nl_session bob_restored;
static nl_session bob_tampered;
static uint8_t initiation[NL_INITIATION_MAX];
static uint8_t packet[8192];
static uint8_t packet2[8192];
static uint8_t packet3[8192];
static uint8_t plain_out[8192];
static uint8_t exported[NL_SESSION_EXPORT_MAX];
static uint8_t payload[4096];
static uint8_t payload2[4096];

static const int64_t NOW = 1700000000000LL;

static void fill_coins(uint8_t *out, size_t len, uint8_t seed)
{
    size_t i;
    for (i = 0; i < len; i++) out[i] = (uint8_t)(seed + i * 37u);
}

static int seal_text(nl_session *session, const char *text, int64_t now,
                     uint8_t *out, size_t *out_len)
{
    uint8_t message_id[16];
    return nl_session_seal(session, (const uint8_t *)text, strlen(text),
                           now, out, 8192, out_len, message_id) == NL_OK;
}

static int open_text(nl_session *session, const uint8_t *wire, size_t len,
                     int64_t now, const char *expected)
{
    size_t plain_len = 0;
    uint8_t message_id[16];
    if (nl_session_open(session, wire, len, now, plain_out,
                        sizeof(plain_out), &plain_len, message_id) !=
        NL_OK)
        return 0;
    return plain_len == strlen(expected) &&
           memcmp(plain_out, expected, plain_len) == 0;
}

int main(void)
{
    uint8_t random48[48];
    uint8_t coins[112];
    uint8_t sender[32];
    uint8_t message_id[16];
    size_t initiation_len = 0;
    size_t packet_len = 0;
    size_t packet2_len = 0;
    size_t packet3_len = 0;
    size_t plain_len = 0;
    size_t exported_len = 0;
    size_t payload_len = 0;
    size_t payload2_len = 0;
    uint8_t tag_a[16];
    uint8_t tag_b[16];
    uint8_t tags[2][16];

    fill_coins(random48, sizeof(random48), 11);
    CHECK(nl_identity_from_random(&alice_id, random48) == NL_OK,
          "identidad alice");
    fill_coins(random48, sizeof(random48), 101);
    CHECK(nl_identity_from_random(&bob_id, random48) == NL_OK,
          "identidad bob");
    fill_coins(coins, sizeof(coins), 7);
    CHECK(nl_prekeys_create(&alice_prekeys, &alice_id, 1, NOW, coins) ==
              NL_OK,
          "prekeys alice");
    fill_coins(coins, sizeof(coins), 55);
    CHECK(nl_prekeys_create(&bob_prekeys, &bob_id, 1, NOW, coins) == NL_OK,
          "prekeys bob");

    /* Iniciacion manipulada: no acepta ni deja sesion a medias. */
    CHECK(nl_session_initiate(&alice, &alice_id, &bob_prekeys.bundle, NOW,
                              initiation, sizeof(initiation),
                              &initiation_len) == NL_OK,
          "initiate alice");
    CHECK(initiation_len == NL_INITIATION_BYTES, "iniciacion 1904 bytes");
    memcpy(packet, initiation, initiation_len);
    packet[initiation_len - 1] ^= 1;
    CHECK(nl_session_accept(&bob_tampered, &bob_prekeys, packet,
                            initiation_len, NOW, sender) != NL_OK,
          "iniciacion manipulada rechazada");
    CHECK(nl_session_id(&bob_tampered) == NULL,
          "sesion manipulada sin activar");

    CHECK(nl_session_accept(&bob, &bob_prekeys, initiation,
                            initiation_len, NOW, sender) == NL_OK,
          "accept bob");
    CHECK(memcmp(sender, alice_id.public_key, 32) == 0,
          "remitente es alice");
    CHECK(nl_session_id(&alice) != NULL && nl_session_id(&bob) != NULL &&
              memcmp(nl_session_id(&alice), nl_session_id(&bob), 16) == 0,
          "mismo sessionId");
    CHECK(nl_session_created_at(&bob) == NOW, "createdAt del sobre");

    /* Ida i vuelta, tamaño bucket i route tag por contador. */
    CHECK(seal_text(&alice, "ola bob", NOW, packet, &packet_len),
          "seal alice");
    CHECK(packet_len == 691, "pakete corto bucket 512");
    CHECK(nl_session_matches_route(&bob, packet, packet_len) == 1,
          "route tag encaja en bob");
    CHECK(nl_session_matches_route(&alice, packet, packet_len) == 0,
          "route tag propio no encaja");
    memcpy(tag_a, packet + 3, 16);
    CHECK(open_text(&bob, packet, packet_len, NOW, "ola bob"),
          "open bob");
    CHECK(nl_session_open(&bob, packet, packet_len, NOW, plain_out,
                          sizeof(plain_out), &plain_len, message_id) ==
              NL_SESSION_REPLAY,
          "replay rechazado como replay");
    CHECK(seal_text(&alice, "segundo", NOW, packet2, &packet2_len),
          "seal alice 2");
    memcpy(tag_b, packet2 + 3, 16);
    CHECK(memcmp(tag_a, tag_b, 16) != 0, "route tag cambia por contador");
    CHECK(open_text(&bob, packet2, packet2_len, NOW, "segundo"),
          "open bob 2");
    CHECK(seal_text(&bob, "ola alice", NOW, packet, &packet_len),
          "seal bob");
    CHECK(open_text(&alice, packet, packet_len, NOW, "ola alice"),
          "open alice");

    /* Salto de contador: sellar 3, abrir el 3o i luego 1o i 2o. */
    CHECK(seal_text(&alice, "salto 1", NOW, packet, &packet_len),
          "seal salto 1");
    CHECK(seal_text(&alice, "salto 2", NOW, packet2, &packet2_len),
          "seal salto 2");
    CHECK(seal_text(&alice, "salto 3", NOW, packet3, &packet3_len),
          "seal salto 3");
    CHECK(open_text(&bob, packet3, packet3_len, NOW, "salto 3"),
          "open salto 3 primero");
    CHECK(open_text(&bob, packet, packet_len, NOW, "salto 1"),
          "open salto 1 con clave guardada");
    CHECK(open_text(&bob, packet2, packet2_len, NOW, "salto 2"),
          "open salto 2 con clave guardada");
    CHECK(nl_session_open(&bob, packet, packet_len, NOW, plain_out,
                          sizeof(plain_out), &plain_len, message_id) ==
              NL_SESSION_REPLAY,
          "salto 1 repetido es replay");

    /* Pakete manipulado: no autentica i no avanza el estado. */
    CHECK(seal_text(&alice, "intacto", NOW, packet, &packet_len),
          "seal intacto");
    memcpy(packet2, packet, packet_len);
    packet2[packet_len - 1] ^= 1;
    CHECK(nl_session_open(&bob, packet2, packet_len, NOW, plain_out,
                          sizeof(plain_out), &plain_len, message_id) ==
              NL_ERR_AUTH,
          "pakete manipulado no autentica");
    CHECK(open_text(&bob, packet, packet_len, NOW, "intacto"),
          "el bueno abre despues del manipulado");

    /* Export/restore: la copia sigue hablando en los dos sentidos. */
    CHECK(nl_session_export(&bob, exported, sizeof(exported),
                            &exported_len) == NL_OK,
          "export bob");
    CHECK(nl_session_restore(&bob_restored, exported, exported_len) ==
              NL_OK,
          "restore bob");
    CHECK(seal_text(&alice, "tras restore", NOW, packet, &packet_len),
          "seal tras restore");
    CHECK(open_text(&bob_restored, packet, packet_len, NOW,
                    "tras restore"),
          "open en restaurada");
    CHECK(seal_text(&bob_restored, "responde restaurada", NOW, packet,
                    &packet_len),
          "seal restaurada");
    CHECK(open_text(&alice, packet, packet_len, NOW,
                    "responde restaurada"),
          "open respuesta restaurada");
    /* A partir de aki bob es la restaurada, para seguir el hilo. */
    bob = bob_restored;

    /* Etiquetas de buzon: peer de uno es me del otro. */
    nl_session_tag_to_peer(&alice, NOW, tag_a);
    nl_session_tags_to_me(&bob, NOW, tags);
    CHECK(memcmp(tag_a, tags[0], 16) == 0, "tagToPeer == tagsToMe oi");
    CHECK(memcmp(tags[0], tags[1], 16) != 0, "tag de ayer distinta");

    /* Ratchet completo: oferta, aceptacion, confirmacion, ack. */
    CHECK(nl_session_rekey_due(&alice, NOW, 0) == 0,
          "rekey no toca todavia");
    CHECK(nl_session_rekey_due(&alice, NOW, 1) == 1, "rekey forzado toca");
    CHECK(nl_session_make_rekey_offer(&alice, NOW, payload,
                                      sizeof(payload), &payload_len) ==
              NL_OK,
          "oferta alice");
    CHECK(payload_len == NL_REKEY_OFFER_BYTES, "oferta 1620 bytes");
    CHECK(nl_session_rekey_due(&alice, NOW, 1) == 0,
          "con pendiente no toca otra");
    CHECK(seal_text(&alice, "oferta sellada", NOW, packet, &packet_len),
          "seal con pendiente");
    CHECK(open_text(&bob, packet, packet_len, NOW, "oferta sellada"),
          "open con pendiente en el par");

    CHECK(nl_session_handle_rekey_offer(&bob, payload, payload_len, NOW,
                                        payload2, sizeof(payload2),
                                        &payload2_len) == NL_OK,
          "bob acepta oferta");
    CHECK(payload2_len == NL_REKEY_ACCEPT_BYTES, "aceptacion 1620 bytes");
    /* Duplicada: misma aceptacion byte a byte. */
    {
        uint8_t again[NL_REKEY_ACCEPT_BYTES];
        size_t again_len = 0;
        CHECK(nl_session_handle_rekey_offer(&bob, payload, payload_len,
                                            NOW, again, sizeof(again),
                                            &again_len) == NL_OK &&
                  again_len == payload2_len &&
                  memcmp(again, payload2, again_len) == 0,
              "oferta duplicada devuelve la misma aceptacion");
    }
    CHECK(nl_session_handle_rekey_accept(&alice, payload2, payload2_len,
                                         NOW, payload, sizeof(payload),
                                         &payload_len) == NL_OK,
          "alice procesa aceptacion");
    CHECK(payload_len == NL_REKEY_CONFIRM_BYTES, "confirmacion 53 bytes");
    /* Confirmacion sellada con la cadena pendiente. */
    CHECK(nl_session_seal_pending(&alice, payload, payload_len, NOW,
                                  packet, sizeof(packet), &packet_len,
                                  message_id) == NL_OK,
          "seal_pending confirmacion");
    CHECK(nl_session_matches_route(&bob, packet, packet_len) == 1,
          "route tag de epoca pendiente encaja");
    CHECK(nl_session_open(&bob, packet, packet_len, NOW, plain_out,
                          sizeof(plain_out), &plain_len, message_id) ==
                  NL_OK &&
              plain_len == payload_len &&
              memcmp(plain_out, payload, plain_len) == 0,
          "bob abre confirmacion i cambia de epoca");
    CHECK(nl_session_verify_rekey_confirm(&bob, plain_out, plain_len,
                                          payload2, sizeof(payload2),
                                          &payload2_len) == NL_OK,
          "bob verifica confirmacion rol 1");
    CHECK(payload2_len == NL_REKEY_CONFIRM_BYTES, "ack 53 bytes");
    CHECK(seal_text(&bob, "ack sellado", NOW, packet2, &packet2_len),
          "seal bob epoca nueva");
    /* El ack de verdad viaja como payload; aki se sella tal cual. */
    CHECK(nl_session_seal(&bob, payload2, payload2_len, NOW, packet,
                          sizeof(packet), &packet_len, message_id) ==
              NL_OK,
          "seal ack");
    CHECK(nl_session_open(&alice, packet, packet_len, NOW, plain_out,
                          sizeof(plain_out), &plain_len, message_id) ==
                  NL_OK &&
              plain_len == payload2_len &&
              memcmp(plain_out, payload2, plain_len) == 0,
          "alice abre ack i cambia de epoca");
    {
        size_t ack_len = 999;
        CHECK(nl_session_verify_rekey_confirm(&alice, plain_out, plain_len,
                                              payload, sizeof(payload),
                                              &ack_len) == NL_OK &&
                  ack_len == 0,
              "alice verifica ack rol 2 i cierra");
    }
    CHECK(open_text(&alice, packet2, packet2_len, NOW, "ack sellado"),
          "texto de bob tras ratchet");

    /* Texto tras el ratchet en los dos sentidos. */
    CHECK(seal_text(&alice, "epoca nueva alice", NOW, packet,
                    &packet_len),
          "seal alice epoca nueva");
    CHECK(open_text(&bob, packet, packet_len, NOW, "epoca nueva alice"),
          "open bob epoca nueva");
    CHECK(seal_text(&bob, "epoca nueva bob", NOW, packet, &packet_len),
          "seal bob epoca nueva");
    CHECK(open_text(&alice, packet, packet_len, NOW, "epoca nueva bob"),
          "open alice epoca nueva");

    /* Export con epoca ya cambiada tambien restaura. */
    CHECK(nl_session_export(&alice, exported, sizeof(exported),
                            &exported_len) == NL_OK,
          "export alice tras ratchet");
    CHECK(nl_session_restore(&bob_tampered, exported, exported_len) ==
              NL_OK,
          "restore alice tras ratchet");
    CHECK(seal_text(&bob, "a la restaurada", NOW, packet, &packet_len),
          "seal a restaurada tras ratchet");
    CHECK(open_text(&bob_tampered, packet, packet_len, NOW,
                    "a la restaurada"),
          "open restaurada tras ratchet");

    CHECK(nl_session_expired(&alice, NOW + NL_SESSION_LIFETIME_MILLIS +
                                        1) == 1,
          "sesion caduca a los 14 dias");

    nl_session_wipe(&alice);
    nl_session_wipe(&bob);
    if (failures == 0) {
        printf("OK\n");
        return 0;
    }
    printf("%d fallos\n", failures);
    return 1;
}
