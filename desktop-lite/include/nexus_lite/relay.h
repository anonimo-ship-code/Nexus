/* SPDX-License-Identifier: CC0-1.0
 * Cliente del rele v3 (fase 5D3) para Nexus Lite, fase L2a.
 * Sin asignacion dinamica ni hilos: buffers fijos con techo, un solo
 * hilo de trabajo, como manda el techo Pentium III. El transporte se
 * inyecta (callback) para poder testear sin red i para k la GUI use
 * el mismo cliente sin duplicar protocolo. */
#ifndef NEXUS_LITE_RELAY_H
#define NEXUS_LITE_RELAY_H

#include <stddef.h>
#include <stdint.h>
#include "nexus_lite/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NL_TAG_BYTES 16
/* Frame de mensajeria legitimo mas grande (Frames.MAX_MESSAGE_BYTES). */
#define NL_MAX_BLOB_BYTES (256u * 1024u)
/* Pagina FETCH2 k pedimos: el servidor capa a 4 MiB, nosotros a 256 KiB
 * para k el buffer fijo entre de sobra en el presupuesto de RAM. */
#define NL_FETCH_LIMIT_BYTES (256u * 1024u)
#define NL_MAX_REPLY_BYTES (320u * 1024u)
#define NL_MAX_DELETE_SEQS 512u
#define NL_RELAY_HOST_MAX 127u

typedef struct {
    char host[NL_RELAY_HOST_MAX + 1];
    uint16_t port;
    /* "host:puerto" tal cual lo firma el cliente Kotlin en cada claim. */
    char relay_id[NL_RELAY_HOST_MAX + 8];
} nl_relay_addr;

/* Transporte: manda un frame i lee la respuesta. 0 si fue bien. */
typedef int (*nl_transport_fn)(void *ctx, const nl_relay_addr *addr,
                               const uint8_t *request, size_t request_len,
                               uint8_t *reply, size_t reply_cap,
                               size_t *reply_len);

/* Parsea "relay:host:puerto". NL_OK o NL_ERR_INVALID. */
nl_status nl_relay_parse_addr(const char *text, nl_relay_addr *out);

/* Etiqueta de buzon de iniciacion rotativa por dia (5D3):
 * SHA-512("NEXUS/v3/inbox/<dia>") con la clave publica detras, 16 B. */
nl_status nl_inbox_tag(const uint8_t identity_public[NL_ED25519_PUBLIC_BYTES],
                       int64_t time_millis, uint8_t out_tag[NL_TAG_BYTES]);

/* Etiqueta de buzon de sesion por dia (5D2/relé): HKDF del secreto de
 * buzon con info "NEXUS/v1/mailbox/<i|r>/<dia>", 16 B. label es 'i'
 * (iniciador a respondedor va con 'r' segun Session.tagToPeer: el
 * iniciador deposita en 'r' i sondea 'i', i al reves). */
nl_status nl_session_mailbox_tag(const uint8_t *mailbox_secret,
                                 size_t mailbox_secret_len, char label,
                                 int64_t time_millis,
                                 uint8_t out_tag[NL_TAG_BYTES]);

/* Clave efimera de reclamacion de un buzon (5D3): HKDF de la seed de
 * identidad con sal = etiqueta. El rele solo ve esta clave publica:
 * no enlaza con la identidad ni con otro buzon u otro dia. */
nl_status nl_relay_claim_seed(const uint8_t identity_seed[NL_ED25519_SEED_BYTES],
                              const uint8_t tag[NL_TAG_BYTES],
                              uint8_t out_seed[NL_ED25519_SEED_BYTES],
                              uint8_t out_public[NL_ED25519_PUBLIC_BYTES]);

/* Deposita un blob ya cifrado. ttl_seconds se capa en el servidor. */
nl_status nl_relay_put(nl_transport_fn call, void *ctx,
                       const nl_relay_addr *addr,
                       const uint8_t tag[NL_TAG_BYTES], int32_t ttl_seconds,
                       const uint8_t *blob, size_t blob_len);

/* Reclama el buzon para la clave efimera asta expiry_millis (48 h en
 * mensajeria). Primer claim gana asta caducar, como en 5D3. */
nl_status nl_relay_claim(nl_transport_fn call, void *ctx,
                         const nl_relay_addr *addr,
                         const uint8_t tag[NL_TAG_BYTES],
                         const uint8_t claim_seed[NL_ED25519_SEED_BYTES],
                         int64_t expiry_millis);

/* Pagina FETCH2 sin destruir. La respuesta cruda queda en reply i los
 * blobs se leen con nl_relay_page_blob sin copiarlos. nonce: 16 B del
 * CSPRNG de la plataforma, nunca reutilizado. */
typedef struct {
    uint64_t cursor;
    int has_more;
    size_t count;
} nl_relay_page;

nl_status nl_relay_fetch2(nl_transport_fn call, void *ctx,
                          const nl_relay_addr *addr,
                          const uint8_t tag[NL_TAG_BYTES],
                          const uint8_t claim_seed[NL_ED25519_SEED_BYTES],
                          uint64_t after_seq, int64_t now_millis,
                          const uint8_t nonce[16],
                          uint8_t *reply, size_t reply_cap,
                          size_t *reply_len, nl_relay_page *page);

/* Blob i-esimo de una pagina ya validada por nl_relay_fetch2. */
nl_status nl_relay_page_blob(const uint8_t *reply, size_t reply_len,
                             size_t index, uint64_t *out_seq,
                             const uint8_t **out_data, size_t *out_len);

/* Borra justo esas secuencias. *out_deleted = cuantas se borraron. */
nl_status nl_relay_delete2(nl_transport_fn call, void *ctx,
                           const nl_relay_addr *addr,
                           const uint8_t tag[NL_TAG_BYTES],
                           const uint8_t claim_seed[NL_ED25519_SEED_BYTES],
                           const uint64_t *seqs, size_t seq_count,
                           int64_t now_millis, const uint8_t nonce[16],
                           int32_t *out_deleted);

/* ---- plataforma (src/net.c): sockets, CSPRNG i reloj ----------------- */

/* Transporte TCP real, un frame por conexion, timeout 4 s. */
int nl_net_call(void *ctx, const nl_relay_addr *addr,
                const uint8_t *request, size_t request_len,
                uint8_t *reply, size_t reply_cap, size_t *reply_len);

/* CSPRNG del sistema: getrandom//dev/urandom, arc4random_buf en macOS,
 * CryptGenRandom en Windows (XP+). 0 si fue bien. */
int nl_random_bytes(uint8_t *out, size_t len);

int64_t nl_now_millis(void);

#ifdef __cplusplus
}
#endif

#endif /* NEXUS_LITE_RELAY_H */
