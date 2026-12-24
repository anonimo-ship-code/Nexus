/* SPDX-License-Identifier: CC0-1.0
 * Sesion 1 a 1 de Nexus Lite (fase L2b2), byte a byte como el
 * Handshake.kt i el Session.kt de Android con sealed sender 5D1,
 * route tag 5D2 i ratchet de epocas 4B:
 *  - iniciacion sellada: el rele no ve kien inicia, solo el bundle
 *    al k va dirijida; dentro van identidad, fecha i firma.
 *  - pakete "NX" v2 con routeTag rotativo por epoca i contador, el
 *    sessionId ya no viaja en claro.
 *  - cadenas simetricas k avanzan por mensaje, claves saltadas
 *    para fuera de orden (maximo 64) i anti-replay.
 *  - epoca nueva cada 100 mensajes o 24 oras, con oferta/aceptacion
 *    ML-KEM-1024 + X25519 i confirmacion con MAC en los dos sentidos.
 * Sin malloc ni ilos: la sesion es una estructura fija de unos
 * 19 KB (tres cadenas de recepcion con sus saltadas i el pendiente
 * con la privada ML-KEM entran de sobra en el techo Pentium III si
 * se guarda estatica, no en la pila). La aleatoriedad sale del
 * CSPRNG de la plataforma (nl_random_bytes) dentro de cada funcion,
 * asi la API no lleva coins i no ay manera de reusar un nonce por
 * despiste del ke llama. */
#ifndef NEXUS_LITE_SESSION_H
#define NEXUS_LITE_SESSION_H

#include <stddef.h>
#include <stdint.h>
#include "nexus_lite/card.h"
#include "nexus_lite/crypto.h"
#include "nexus_lite/relay.h"
#include "nexus_lite/wire.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Bufferes recomendados para el ke llama. El export normal cabe de
 * sobra; solo con las tres cadenas a 64 saltadas a la vez podria
 * pasar de 16 KB i entonces export devuelve NL_ERR_INVALID. */
#define NL_SESSION_EXPORT_MAX 16384u
#define NL_INITIATION_MAX 2048u
#define NL_INITIATION_BYTES 1904u
#define NL_SESSION_PACKET_HEADER_BYTES 51u
#define NL_SESSION_MAX_SKIP 64u
#define NL_SESSION_LIFETIME_MILLIS (14LL * 24 * 3600 * 1000)
#define NL_SESSION_TTL_MILLIS (7LL * 24 * 3600 * 1000)
#define NL_REKEY_OFFER_BYTES 1620u
#define NL_REKEY_ACCEPT_BYTES 1620u
#define NL_REKEY_CONFIRM_BYTES 53u

/* Replay no es un error de verdad: el pakete ya se abrio antes i la
 * CLI tiene k reenviar el recibo con el message_id devuelto. Va
 * como valor positivo aparte para no confundirlo con NL_OK. */
#define NL_SESSION_REPLAY ((nl_status)1)

/* La declara crypto.h (frente del bucket PaddingPolicy); se repite
 * aki tal cual para k esta cabecera compile sola, una redeclaracion
 * identica es legal en C i no pasa nada. bucket_bytes es el tamaño
 * enmarcado ya calculado con la escalera 512..65536. */
nl_status nl_kalyna512_kgcm_encrypt_bucket(
    uint8_t *out, size_t out_cap, size_t *out_len,
    const uint8_t key[NL_KALYNA_KEY_BYTES],
    const uint8_t nonce[NL_KALYNA_NONCE_BYTES],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *plaintext, size_t plaintext_len,
    size_t bucket_bytes);

/* Cadena de recepcion: clave actual, siguiente contador esperado i
 * claves de mensaje saltadas guardadas para cuando llegen tarde.
 * No tocar a mano, solo lo mueven las funciones de abajo. */
typedef struct {
    uint8_t key[64];
    int64_t next;
    size_t skipped_count;
    struct {
        int64_t counter;
        uint8_t key[64];
    } skipped[NL_SESSION_MAX_SKIP];
} nl_session_recv;

/* Epoca pendiente del ratchet. Si somos el oferente i aun no a
 * llegado la aceptacion, guarda las privadas efimeras; en cuanto se
 * derivan las cadenas nuevas se borran. Si somos el aceptante, las
 * cadenas nuevas ya estan derivadas i se espera la confirmacion. */
typedef struct {
    int64_t epoch;
    int64_t created_at;
    int offerer;
    int has_private;
    uint8_t kem_private[NL_MLKEM1024_PRIVATE_BYTES];
    uint8_t x25519_private[NL_X25519_BYTES];
    uint8_t transcript[64];
    int has_new_chains;
    uint8_t new_root[64];
    uint8_t new_send_key[64];
    int64_t new_send_counter;
    nl_session_recv new_recv;
} nl_session_pending;

typedef struct nl_session {
    int active; /* 1 tras initiate/accept/restore, 0 si esta a cero */
    uint8_t session_id[16];
    uint8_t mailbox_secret[32];
    uint8_t root[64];
    int initiator;
    int64_t created_at;
    uint8_t send_key[64];
    int64_t send_counter;
    nl_session_recv recv;
    int has_prev_recv; /* cadena de la epoca anterior, una sola */
    nl_session_recv prev_recv;
    int64_t epoch;
    int64_t epoch_started_at;
    int64_t epoch_messages;
    int has_pending;
    nl_session_pending pending;
    int has_confirm_transcript;
    uint8_t confirm_transcript[64];
    int has_last_accept; /* aceptacion cacheada para duplicados */
    int64_t last_accept_epoch;
    uint8_t last_accept[NL_REKEY_ACCEPT_BYTES];
    size_t last_accept_len;
} nl_session;

/* Inicia sesion contra el bundle del par: deja la sesion lista i
 * escribe la iniciacion sellada (1904 bytes) para depositarla en el
 * buzon de iniciacion del destinatario. El bundle tiene k ser
 * autentico (NL_ERR_AUTH) i usable ahora (NL_ERR_INVALID). Si algo
 * falla la sesion no se toca. */
nl_status nl_session_initiate(nl_session *session,
                              const nl_identity *identity,
                              const nl_bundle *bundle, int64_t now,
                              uint8_t *initiation_out, size_t cap,
                              size_t *initiation_len);

/* Acepta una iniciacion contra nuestras prekeys: comprueba bundle,
 * gracia de 48 oras, frescura (72 oras atras, 5 minutos adelante),
 * bundle usable al crearse i firma. Devuelve la identidad del
 * remitente en sender_identity solo si todo autentica; si falla,
 * sender_identity keda a cero i la sesion no se toca. */
nl_status nl_session_accept(nl_session *session,
                            const nl_prekeys *prekeys,
                            const uint8_t *initiation, size_t len,
                            int64_t now, uint8_t sender_identity[32]);

/* Sella un pakete con la cadena actual (o con la pendiente en
 * seal_pending, para la confirmacion del ratchet). TTL fijo de
 * 7 dias, relleno por bucket PaddingPolicy. message_id sale con el
 * id puesto en cabecera. Si el buffer no cabe o la sesion caduco
 * (mas de 14 dias) devuelve NL_ERR_INVALID i la cadena no avanza. */
nl_status nl_session_seal(nl_session *session, const uint8_t *plain,
                          size_t len, int64_t now, uint8_t *out,
                          size_t cap, size_t *out_len,
                          uint8_t message_id[16]);
nl_status nl_session_seal_pending(nl_session *session,
                                  const uint8_t *plain, size_t len,
                                  int64_t now, uint8_t *out, size_t cap,
                                  size_t *out_len,
                                  uint8_t message_id[16]);

/* Abre un pakete probando cadena pendiente, actual i anterior; solo
 * se confirma el estado de la k autentica, un pakete manipulado no
 * desincroniza nada. plain_out necesita cap >= len - 183 (el
 * enmarcado entero) o devuelve NL_ERR_INVALID sin tocar estado.
 * Devuelve NL_SESSION_REPLAY si ya se abrio (message_id puesto para
 * reenviar el recibo), NL_ERR_AUTH si no autentica, NL_ERR_INVALID
 * si esta malformado, caducado o demasiado adelantado. */
nl_status nl_session_open(nl_session *session, const uint8_t *wire,
                          size_t len, int64_t now, uint8_t *plain_out,
                          size_t cap, size_t *plain_len,
                          uint8_t message_id[16]);

/* 1 si el routeTag del pakete es de esta sesion en alguna epoca
 * viva (pendiente, actual o anterior), 0 si no o si esta mal. */
int nl_session_matches_route(const nl_session *session,
                             const uint8_t *wire, size_t len);

/* Etiquetas de buzon de sesion por dia: a donde depositamos para el
 * par (solo oi) i donde recogemos lo nuestro (oi i ayer). */
void nl_session_tag_to_peer(const nl_session *session, int64_t now,
                            uint8_t tag[16]);
void nl_session_tags_to_me(const nl_session *session, int64_t now,
                           uint8_t tags[2][16]);

/* 1 si toca epoca nueva: forzado, 100 mensajes o 24 oras de epoca,
 * sin pendiente vivo i sin sesion caducada. */
int nl_session_rekey_due(const nl_session *session, int64_t now,
                         int force);

/* Crea la oferta de epoca nueva (payload de 1620 bytes para sellar
 * con nl_session_seal como tipo REKEY_OFFER). Solo se niega si ya
 * ay un pendiente vivo o la sesion caduco; el cuando lo decide el
 * ke llama con nl_session_rekey_due (asi puede forzar al aceptar
 * una iniciacion, como ace Android). */
nl_status nl_session_make_rekey_offer(nl_session *session, int64_t now,
                                      uint8_t *payload, size_t cap,
                                      size_t *len);

/* Procesa una oferta recibida ya abierta. Si toca aceptar escribe
 * el payload de aceptacion (1620 bytes, a sellar con seal); si no
 * ay respuesta (epoca k no toca, colision siendo iniciadores,
 * oferta manipulada) deja accept_len a 0 con NL_OK, como Android
 * k lo ignora sin tocar estado. Duplicada ya aceptada: devuelve la
 * misma aceptacion byte a byte. */
nl_status nl_session_handle_rekey_offer(nl_session *session,
                                        const uint8_t *payload,
                                        size_t len, int64_t now,
                                        uint8_t *accept_out, size_t cap,
                                        size_t *accept_len);

/* Procesa la aceptacion de nuestra oferta: deriva la epoca nueva i
 * devuelve el payload de confirmacion rol 1 (53 bytes) para sellar
 * con nl_session_seal_pending. Duplicada o k no toca: len 0. */
nl_status nl_session_handle_rekey_accept(nl_session *session,
                                         const uint8_t *payload,
                                         size_t len, int64_t now,
                                         uint8_t *confirm_out,
                                         size_t cap, size_t *confirm_len);

/* Verifica la confirmacion tras abrir el pakete k izo el cambio de
 * epoca. Rol 1: devuelve el ack rol 2 (53 bytes) para sellar ya con
 * seal. Rol 2: cierra el ratchet i ack_len keda a 0. MAC malo:
 * NL_ERR_AUTH. */
nl_status nl_session_verify_rekey_confirm(nl_session *session,
                                          const uint8_t *payload,
                                          size_t len, uint8_t *ack_out,
                                          size_t cap, size_t *ack_len);

/* Persistencia local formato Session.export de Android: Wire de 17
 * campos con cadenas, contadores, saltadas, raiz, pendiente i
 * cache de aceptacion. Restore acepta tambien el legacy de 9
 * campos migrando la raiz. Si restore falla la sesion keda a cero,
 * no a medias. */
nl_status nl_session_export(const nl_session *session, uint8_t *out,
                            size_t cap, size_t *len);
nl_status nl_session_restore(nl_session *session, const uint8_t *data,
                             size_t len);

const uint8_t *nl_session_id(const nl_session *session);
int64_t nl_session_created_at(const nl_session *session);
int nl_session_expired(const nl_session *session, int64_t now);
void nl_session_wipe(nl_session *session);

#ifdef __cplusplus
}
#endif

#endif /* NEXUS_LITE_SESSION_H */
