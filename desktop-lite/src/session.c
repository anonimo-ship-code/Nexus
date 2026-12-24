/* SPDX-License-Identifier: CC0-1.0
 * Sesion Lite: ver session.h. Todo el protocolo sale de Handshake.kt
 * i Session.kt tal cual, sin inventar nada: mismos textos de
 * dominio, mismos tamaños i mismo orden de comprobaciones. Los
 * secretos intermedios se borran con nl_wipe antes de volver i el
 * estado solo se confirma cuando el AEAD autentica. */
#include "nexus_lite/session.h"

#include <stdio.h>
#include <string.h>

#define NL_DAY_MILLIS (24LL * 3600 * 1000)
#define NL_PENDING_LIFETIME_MILLIS (7LL * NL_DAY_MILLIS)
#define NL_REKEY_MESSAGE_LIMIT 100LL
#define NL_REKEY_AGE_MILLIS NL_DAY_MILLIS
#define NL_BUNDLE_GRACE_MILLIS (48LL * 3600 * 1000)
#define NL_INIT_FRESH_MILLIS (72LL * 3600 * 1000)
#define NL_CLOCK_SKEW_MILLIS (5LL * 60 * 1000)
/* recvBytes con las 64 saltadas: 68 + 12 + 4 + 64*72. */
#define NL_RECV_BYTES_MAX 4692u
#define NL_SKIPPED_RAW_MAX (NL_SESSION_MAX_SKIP * 72u)

/* Scratch para campos anidados del export, un solo ilo como todo
 * Lite. El pendiente mas grande (derivado i con privadas de un
 * restore de Android) ronda los 8,2 KB, asi k sobra. */
static uint8_t export_scratch[12288];

/* ---- utilidades chicas ---------------------------------------------- */

static int64_t get_i64be(const uint8_t *p)
{
    return nl_wire_to_long(p);
}

static void put_i64be(uint8_t *p, int64_t value)
{
    nl_wire_long_bytes(value, p);
}

/* Diferencia a-b cuando a>b, sin desbordar con fechas raras. */
static uint64_t diff_millis(int64_t a, int64_t b)
{
    return (uint64_t)a - (uint64_t)b;
}

static nl_status hkdf_text(uint8_t *out, size_t out_len,
                           const uint8_t *ikm, size_t ikm_len,
                           const uint8_t *salt, size_t salt_len,
                           const char *info)
{
    return nl_hkdf_sha512(out, out_len, ikm, ikm_len, salt, salt_len,
                          (const uint8_t *)info, strlen(info));
}

static int session_live(const nl_session *session)
{
    return session != NULL && session->active;
}

int nl_session_expired(const nl_session *session, int64_t now)
{
    if (!session_live(session)) return 1;
    return now > session->created_at &&
           diff_millis(now, session->created_at) >
               (uint64_t)NL_SESSION_LIFETIME_MILLIS;
}

const uint8_t *nl_session_id(const nl_session *session)
{
    return session_live(session) ? session->session_id : NULL;
}

int64_t nl_session_created_at(const nl_session *session)
{
    return session_live(session) ? session->created_at : 0;
}

void nl_session_wipe(nl_session *session)
{
    if (session != NULL) nl_wipe(session, sizeof(*session));
}

static int pending_expired(const nl_session *session, int64_t now)
{
    return session->has_pending && now > session->pending.created_at &&
           diff_millis(now, session->pending.created_at) >
               (uint64_t)NL_PENDING_LIFETIME_MILLIS;
}

static void clear_pending(nl_session *session)
{
    nl_wipe(&session->pending, sizeof(session->pending));
    session->has_pending = 0;
}

/* Bucket PaddingPolicy: escalera asta 65536 i luego multiplos. */
static size_t bucket_for(size_t plain_len)
{
    static const size_t ladder[] = {512, 1024, 2048, 4096,
                                    8192, 16384, 32768, 65536};
    size_t need = plain_len + 4;
    size_t i;
    for (i = 0; i < sizeof(ladder) / sizeof(ladder[0]); i++) {
        if (need <= ladder[i]) return ladder[i];
    }
    return ((need + 65535u) / 65536u) * 65536u;
}

/* Route tag 5D2: ata buzon, sentido, epoca i contador. */
static nl_status route_tag(const nl_session *session, int from_initiator,
                           int64_t epoch, int64_t counter, uint8_t out[16])
{
    char info[64];
    int written = snprintf(info, sizeof(info), "NEXUS/v4/route/%c/%lld/%lld",
                           from_initiator ? 'i' : 'r',
                           (long long)epoch, (long long)counter);
    if (written < 0 || (size_t)written >= sizeof(info))
        return NL_ERR_INVALID;
    return nl_hkdf_sha512(out, 16, session->mailbox_secret, 32,
                          session->session_id, 16,
                          (const uint8_t *)info, (size_t)written);
}

/* Clave de mensaje i siguiente cadena desde la cadena actual. */
static nl_status chain_step(const uint8_t chain[64], uint8_t message_key[64],
                            uint8_t next_chain[64])
{
    nl_status status = hkdf_text(message_key, 64, chain, 64, NULL, 0,
                                 "NEXUS/v1/message-key");
    if (status != NL_OK) return status;
    return hkdf_text(next_chain, 64, chain, 64, NULL, 0,
                     "NEXUS/v1/next-chain");
}

/* ---- handshake: iniciacion sellada ----------------------------------- */

/* Transcript del handshake, igual en los dos lados. */
static nl_status handshake_transcript(const nl_bundle *bundle,
                                      const uint8_t identity_key[32],
                                      const uint8_t eph_public[32],
                                      const uint8_t kem_ct[1568],
                                      int64_t created_at,
                                      uint8_t transcript[64])
{
    uint8_t bundle_bytes[2048];
    uint8_t wire_bytes[4096];
    size_t bundle_len = 0;
    size_t wire_len = 0;
    nl_wire_writer w;
    nl_status status = nl_bundle_serialize(bundle, bundle_bytes,
                                           sizeof(bundle_bytes),
                                           &bundle_len);
    if (status != NL_OK) return status;
    nl_wire_init(&w, wire_bytes, sizeof(wire_bytes));
    nl_wire_text(&w, "NEXUS/v3/transcript");
    nl_wire_field(&w, bundle_bytes, bundle_len);
    nl_wire_field(&w, identity_key, 32);
    nl_wire_field(&w, eph_public, 32);
    nl_wire_field(&w, kem_ct, NL_MLKEM1024_CIPHERTEXT_BYTES);
    nl_wire_long(&w, created_at);
    nl_wire_long(&w, bundle->generation);
    nl_wire_field(&w, bundle->bundle_id, NL_BUNDLE_ID_BYTES);
    status = nl_wire_finish(&w, &wire_len);
    if (status != NL_OK) return status;
    return nl_sha512(transcript, wire_bytes, wire_len);
}

/* coreHash de la envoltura sealed sender: sal del HKDF i AAD. */
static nl_status sealed_core_hash(const nl_bundle *bundle,
                                  const uint8_t eph_public[32],
                                  const uint8_t kem_ct[1568],
                                  uint8_t core_hash[64])
{
    uint8_t wire_bytes[2048];
    size_t wire_len = 0;
    nl_wire_writer w;
    nl_status status;
    nl_wire_init(&w, wire_bytes, sizeof(wire_bytes));
    nl_wire_text(&w, "NEXUS/v3/sealed-sender");
    nl_wire_field(&w, bundle->bundle_id, NL_BUNDLE_ID_BYTES);
    nl_wire_long(&w, bundle->generation);
    nl_wire_field(&w, eph_public, 32);
    nl_wire_field(&w, kem_ct, NL_MLKEM1024_CIPHERTEXT_BYTES);
    status = nl_wire_finish(&w, &wire_len);
    if (status != NL_OK) return status;
    return nl_sha512(core_hash, wire_bytes, wire_len);
}

/* Rellena la sesion desde el material de 240 bytes ya derivado. */
static void session_from_material(nl_session *session,
                                  const uint8_t material[240],
                                  int initiator, int64_t created_at)
{
    nl_session_wipe(session);
    session->active = 1;
    session->initiator = initiator;
    session->created_at = created_at;
    session->epoch = 0;
    session->epoch_started_at = created_at;
    session->epoch_messages = 0;
    memcpy(session->session_id, material + 128, 16);
    memcpy(session->mailbox_secret, material + 144, 32);
    memcpy(session->root, material + 176, 64);
    /* Iniciador envia por A i recibe por B, receptor al reves. */
    memcpy(session->send_key, material + (initiator ? 0 : 64), 64);
    memcpy(session->recv.key, material + (initiator ? 64 : 0), 64);
    session->send_counter = 0;
    session->recv.next = 0;
    session->recv.skipped_count = 0;
}

static nl_status derive_root_material(const uint8_t ikm[64],
                                      const uint8_t transcript[64],
                                      uint8_t material[240])
{
    return hkdf_text(material, 240, ikm, 64, transcript, 64,
                     "NEXUS/v3/root");
}

nl_status nl_session_initiate(nl_session *session,
                              const nl_identity *identity,
                              const nl_bundle *bundle, int64_t now,
                              uint8_t *initiation_out, size_t cap,
                              size_t *initiation_len)
{
    uint8_t x_private[32];
    uint8_t eph_public[32];
    uint8_t kem_coins[32];
    uint8_t kem_ct[NL_MLKEM1024_CIPHERTEXT_BYTES];
    uint8_t ikm[64];
    uint8_t transcript[64];
    uint8_t core_hash[64];
    uint8_t envelope_key[64];
    uint8_t signature[64];
    uint8_t inner[128];
    size_t inner_len = 0;
    uint8_t sealed[192];
    size_t sealed_len = 0;
    uint8_t nonce[64];
    uint8_t material[240];
    uint8_t sign_bytes[128];
    size_t sign_len = 0;
    nl_wire_writer w;
    nl_status status;

    if (session == NULL || identity == NULL || bundle == NULL ||
        initiation_out == NULL || initiation_len == NULL || now < 0)
        return NL_ERR_INVALID;
    *initiation_len = 0;
    if (cap < NL_INITIATION_BYTES) return NL_ERR_INVALID;
    if (!nl_bundle_authentic(bundle)) return NL_ERR_AUTH;
    if (!nl_bundle_usable_at(bundle, now)) return NL_ERR_INVALID;

    status = NL_ERR_INVALID;
    if (nl_random_bytes(x_private, sizeof(x_private)) != 0) goto done;
    if (nl_random_bytes(kem_coins, sizeof(kem_coins)) != 0) goto done;
    if (nl_random_bytes(nonce, sizeof(nonce)) != 0) goto done;
    status = nl_x25519_base(eph_public, x_private);
    if (status != NL_OK) goto done;
    status = nl_mlkem1024_encaps_with_coins(kem_ct, ikm, bundle->kem_public,
                                            kem_coins);
    if (status != NL_OK) goto done;
    status = nl_x25519(ikm + 32, x_private, bundle->x25519_public);
    if (status != NL_OK) goto done;

    status = handshake_transcript(bundle, identity->public_key, eph_public,
                                  kem_ct, now, transcript);
    if (status != NL_OK) goto done;
    nl_wire_init(&w, sign_bytes, sizeof(sign_bytes));
    nl_wire_text(&w, "NEXUS/v3/init-sealed");
    nl_wire_field(&w, transcript, 64);
    status = nl_wire_finish(&w, &sign_len);
    if (status != NL_OK) goto done;
    status = nl_identity_sign(identity, sign_bytes, sign_len, signature);
    if (status != NL_OK) goto done;

    status = sealed_core_hash(bundle, eph_public, kem_ct, core_hash);
    if (status != NL_OK) goto done;
    status = hkdf_text(envelope_key, 64, ikm, 64, core_hash, 64,
                       "NEXUS/v3/sealed-sender-key");
    if (status != NL_OK) goto done;
    nl_wire_init(&w, inner, sizeof(inner));
    nl_wire_field(&w, identity->public_key, 32);
    nl_wire_long(&w, now);
    nl_wire_field(&w, signature, 64);
    status = nl_wire_finish(&w, &inner_len);
    if (status != NL_OK) goto done;
    status = nl_kalyna512_kgcm_encrypt(sealed, sizeof(sealed), &sealed_len,
                                       envelope_key, nonce, core_hash, 64,
                                       inner, inner_len);
    if (status != NL_OK || sealed_len != sizeof(sealed)) {
        status = NL_ERR_INVALID;
        goto done;
    }

    nl_wire_init(&w, initiation_out, cap);
    nl_wire_field(&w, eph_public, 32);
    nl_wire_field(&w, kem_ct, NL_MLKEM1024_CIPHERTEXT_BYTES);
    nl_wire_long(&w, bundle->generation);
    nl_wire_field(&w, bundle->bundle_id, NL_BUNDLE_ID_BYTES);
    nl_wire_field(&w, nonce, 64);
    nl_wire_field(&w, sealed, sizeof(sealed));
    status = nl_wire_finish(&w, initiation_len);
    if (status != NL_OK) goto done;

    status = derive_root_material(ikm, transcript, material);
    if (status != NL_OK) {
        *initiation_len = 0;
        goto done;
    }
    session_from_material(session, material, 1, now);
    status = NL_OK;
done:
    nl_wipe(x_private, sizeof(x_private));
    nl_wipe(kem_coins, sizeof(kem_coins));
    nl_wipe(ikm, sizeof(ikm));
    nl_wipe(envelope_key, sizeof(envelope_key));
    nl_wipe(material, sizeof(material));
    return status;
}

nl_status nl_session_accept(nl_session *session,
                            const nl_prekeys *prekeys,
                            const uint8_t *initiation, size_t len,
                            int64_t now, uint8_t sender_identity[32])
{
    nl_wire_field_view f[6];
    nl_wire_field_view inner_f[3];
    size_t count = 0;
    size_t inner_count = 0;
    const nl_bundle *bundle;
    uint8_t ikm[64];
    uint8_t core_hash[64];
    uint8_t envelope_key[64];
    uint8_t inner[128];
    size_t inner_len = 0;
    int64_t created_at;
    uint8_t transcript[64];
    uint8_t sign_bytes[128];
    size_t sign_len = 0;
    uint8_t material[240];
    nl_wire_writer w;
    nl_status status;

    if (session == NULL || prekeys == NULL || initiation == NULL ||
        sender_identity == NULL || now < 0)
        return NL_ERR_INVALID;
    memset(sender_identity, 0, 32);
    bundle = &prekeys->bundle;
    if (nl_wire_split(initiation, len, f, 6,
                      NL_MLKEM1024_CIPHERTEXT_BYTES, &count) != NL_OK ||
        count != 6 || f[0].len != 32 ||
        f[1].len != NL_MLKEM1024_CIPHERTEXT_BYTES || f[2].len != 8 ||
        f[3].len != NL_BUNDLE_ID_BYTES || f[4].len != 64 ||
        f[5].len != 192)
        return NL_ERR_INVALID;

    /* Prechequeo: la iniciacion nombra este bundle i no paso la
     * gracia de 48 oras tras caducar, como en Android. */
    if (get_i64be(f[2].data) != bundle->generation ||
        !nl_ct_equal(f[3].data, bundle->bundle_id, NL_BUNDLE_ID_BYTES))
        return NL_ERR_AUTH;
    if (now > bundle->expires_at &&
        diff_millis(now, bundle->expires_at) >=
            (uint64_t)NL_BUNDLE_GRACE_MILLIS)
        return NL_ERR_AUTH;

    status = nl_mlkem1024_decaps(ikm, prekeys->kem_private, f[1].data);
    if (status != NL_OK) goto done;
    status = nl_x25519(ikm + 32, prekeys->x25519_private, f[0].data);
    if (status != NL_OK) {
        status = NL_ERR_INVALID;
        goto done;
    }
    status = sealed_core_hash(bundle, f[0].data, f[1].data, core_hash);
    if (status != NL_OK) goto done;
    status = hkdf_text(envelope_key, 64, ikm, 64, core_hash, 64,
                       "NEXUS/v3/sealed-sender-key");
    if (status != NL_OK) goto done;
    status = nl_kalyna512_kgcm_decrypt(inner, sizeof(inner), &inner_len,
                                       envelope_key, f[4].data, core_hash,
                                       64, f[5].data, f[5].len);
    if (status != NL_OK) {
        status = NL_ERR_AUTH;
        goto done;
    }
    if (nl_wire_split(inner, inner_len, inner_f, 3, 64, &inner_count) !=
            NL_OK ||
        inner_count != 3 || inner_f[0].len != 32 || inner_f[1].len != 8 ||
        inner_f[2].len != 64) {
        status = NL_ERR_AUTH;
        goto done;
    }
    created_at = get_i64be(inner_f[1].data);
    if ((created_at > now &&
         diff_millis(created_at, now) > (uint64_t)NL_CLOCK_SKEW_MILLIS) ||
        (now > created_at &&
         diff_millis(now, created_at) > (uint64_t)NL_INIT_FRESH_MILLIS)) {
        status = NL_ERR_INVALID;
        goto done;
    }
    if (!nl_bundle_usable_at(bundle, created_at)) {
        status = NL_ERR_AUTH;
        goto done;
    }
    status = handshake_transcript(bundle, inner_f[0].data, f[0].data,
                                  f[1].data, created_at, transcript);
    if (status != NL_OK) goto done;
    nl_wire_init(&w, sign_bytes, sizeof(sign_bytes));
    nl_wire_text(&w, "NEXUS/v3/init-sealed");
    nl_wire_field(&w, transcript, 64);
    status = nl_wire_finish(&w, &sign_len);
    if (status != NL_OK) goto done;
    if (!nl_identity_verify(inner_f[0].data, sign_bytes, sign_len,
                            inner_f[2].data)) {
        status = NL_ERR_AUTH;
        goto done;
    }
    status = derive_root_material(ikm, transcript, material);
    if (status != NL_OK) goto done;
    memcpy(sender_identity, inner_f[0].data, 32);
    session_from_material(session, material, 0, created_at);
    status = NL_OK;
done:
    nl_wipe(ikm, sizeof(ikm));
    nl_wipe(envelope_key, sizeof(envelope_key));
    nl_wipe(material, sizeof(material));
    nl_wipe(inner, sizeof(inner));
    return status;
}

/* ---- paketes ---------------------------------------------------------- */

static nl_status seal_common(nl_session *session, int use_pending,
                             const uint8_t *plain, size_t len, int64_t now,
                             uint8_t *out, size_t cap, size_t *out_len,
                             uint8_t message_id[16])
{
    static const uint8_t empty_plain = 0;
    uint8_t *chain_key;
    int64_t *counter;
    int64_t epoch;
    size_t bucket;
    size_t total;
    uint8_t message_key[64];
    uint8_t next_chain[64];
    uint8_t aad[64];
    size_t sealed_len = 0;
    nl_status status;

    if (!session_live(session) || out == NULL || out_len == NULL ||
        message_id == NULL || now < 0 || (plain == NULL && len != 0) ||
        len > NL_KALYNA_MAX_PLAINTEXT_BYTES)
        return NL_ERR_INVALID;
    *out_len = 0;
    if (nl_session_expired(session, now)) return NL_ERR_INVALID;
    if (use_pending) {
        if (!session->has_pending || !session->pending.has_new_chains)
            return NL_ERR_INVALID;
        if (pending_expired(session, now)) {
            clear_pending(session);
            return NL_ERR_INVALID;
        }
        chain_key = session->pending.new_send_key;
        counter = &session->pending.new_send_counter;
        epoch = session->pending.epoch;
    } else {
        chain_key = session->send_key;
        counter = &session->send_counter;
        epoch = session->epoch;
    }
    if (*counter < 0 || *counter == INT64_MAX ||
        now > INT64_MAX - NL_SESSION_TTL_MILLIS)
        return NL_ERR_INVALID;
    bucket = bucket_for(len);
    total = NL_SESSION_PACKET_HEADER_BYTES + NL_KALYNA_NONCE_BYTES + bucket +
            NL_KALYNA_TAG_BYTES;
    if (cap < total) return NL_ERR_INVALID;

    /* Cabecera NX v2: routeTag, id, contador i caducidad. */
    out[0] = 'N';
    out[1] = 'X';
    out[2] = 2;
    status = route_tag(session, session->initiator, epoch, *counter,
                       out + 3);
    if (status != NL_OK) return status;
    if (nl_random_bytes(out + 19, 16) != 0) return NL_ERR_INVALID;
    put_i64be(out + 35, *counter);
    put_i64be(out + 43, now + NL_SESSION_TTL_MILLIS);
    if (nl_random_bytes(out + NL_SESSION_PACKET_HEADER_BYTES,
                        NL_KALYNA_NONCE_BYTES) != 0)
        return NL_ERR_INVALID;
    memset(aad, 0, sizeof(aad));
    memcpy(aad, out, NL_SESSION_PACKET_HEADER_BYTES);

    status = chain_step(chain_key, message_key, next_chain);
    if (status != NL_OK) goto done;
    status = nl_kalyna512_kgcm_encrypt_bucket(
        out + NL_SESSION_PACKET_HEADER_BYTES + NL_KALYNA_NONCE_BYTES,
        cap - NL_SESSION_PACKET_HEADER_BYTES - NL_KALYNA_NONCE_BYTES,
        &sealed_len, message_key,
        out + NL_SESSION_PACKET_HEADER_BYTES, aad, sizeof(aad),
        plain != NULL ? plain : &empty_plain, len, bucket);
    if (status != NL_OK ||
        sealed_len != bucket + NL_KALYNA_TAG_BYTES) {
        if (status == NL_OK) status = NL_ERR_INVALID;
        goto done;
    }
    /* Solo con el pakete ya sellado avanza la cadena. */
    memcpy(chain_key, next_chain, 64);
    (*counter)++;
    if (!use_pending) session->epoch_messages++;
    memcpy(message_id, out + 19, 16);
    *out_len = total;
    status = NL_OK;
done:
    nl_wipe(message_key, sizeof(message_key));
    nl_wipe(next_chain, sizeof(next_chain));
    return status;
}

nl_status nl_session_seal(nl_session *session, const uint8_t *plain,
                          size_t len, int64_t now, uint8_t *out,
                          size_t cap, size_t *out_len,
                          uint8_t message_id[16])
{
    return seal_common(session, 0, plain, len, now, out, cap, out_len,
                       message_id);
}

nl_status nl_session_seal_pending(nl_session *session,
                                  const uint8_t *plain, size_t len,
                                  int64_t now, uint8_t *out, size_t cap,
                                  size_t *out_len,
                                  uint8_t message_id[16])
{
    return seal_common(session, 1, plain, len, now, out, cap, out_len,
                       message_id);
}

/* Recorta las saltadas a las 64 mas recientes (contador mayor). */
static void trim_skipped(nl_session_recv *recv)
{
    while (recv->skipped_count > NL_SESSION_MAX_SKIP) {
        size_t i;
        size_t oldest = 0;
        for (i = 1; i < recv->skipped_count; i++) {
            if (recv->skipped[i].counter < recv->skipped[oldest].counter)
                oldest = i;
        }
        nl_wipe(&recv->skipped[oldest], sizeof(recv->skipped[oldest]));
        memmove(&recv->skipped[oldest], &recv->skipped[oldest + 1],
                (recv->skipped_count - oldest - 1) *
                    sizeof(recv->skipped[0]));
        recv->skipped_count--;
    }
}

/* Prueba una cadena de recepcion. Solo toca el estado si autentica.
 * replay/too_far salen a 1 para clasificar el fallo si ninguna
 * cadena abre. */
static nl_status recv_try(nl_session_recv *recv, const uint8_t *wire,
                          size_t len, int64_t counter, uint8_t *plain_out,
                          size_t cap, size_t *plain_len, int *replay,
                          int *too_far)
{
    uint8_t aad[64];
    uint8_t message_key[64];
    uint8_t next_chain[64];
    uint8_t chain[64];
    nl_status status;
    size_t i;

    memset(aad, 0, sizeof(aad));
    memcpy(aad, wire, NL_SESSION_PACKET_HEADER_BYTES);
    if (counter < recv->next) {
        for (i = 0; i < recv->skipped_count; i++) {
            if (recv->skipped[i].counter == counter) break;
        }
        if (i == recv->skipped_count) {
            *replay = 1;
            return NL_ERR_AUTH;
        }
        status = nl_kalyna512_kgcm_decrypt(
            plain_out, cap, plain_len, recv->skipped[i].key,
            wire + NL_SESSION_PACKET_HEADER_BYTES, aad, sizeof(aad),
            wire + NL_SESSION_PACKET_HEADER_BYTES + NL_KALYNA_NONCE_BYTES,
            len - NL_SESSION_PACKET_HEADER_BYTES - NL_KALYNA_NONCE_BYTES);
        if (status != NL_OK) return NL_ERR_AUTH;
        nl_wipe(&recv->skipped[i], sizeof(recv->skipped[i]));
        memmove(&recv->skipped[i], &recv->skipped[i + 1],
                (recv->skipped_count - i - 1) * sizeof(recv->skipped[0]));
        recv->skipped_count--;
        return NL_OK;
    }
    if (counter == INT64_MAX ||
        counter - recv->next > (int64_t)NL_SESSION_MAX_SKIP) {
        *too_far = 1;
        return NL_ERR_INVALID;
    }
    /* Primera pasada sin guardar nada: llegar a la clave del pakete
     * i ver si autentica. Si no, el estado ni se entera. */
    memcpy(chain, recv->key, 64);
    for (i = 0; i < (size_t)(counter - recv->next); i++) {
        status = chain_step(chain, message_key, next_chain);
        if (status != NL_OK) goto done;
        memcpy(chain, next_chain, 64);
    }
    status = chain_step(chain, message_key, next_chain);
    if (status != NL_OK) goto done;
    status = nl_kalyna512_kgcm_decrypt(
        plain_out, cap, plain_len, message_key,
        wire + NL_SESSION_PACKET_HEADER_BYTES, aad, sizeof(aad),
        wire + NL_SESSION_PACKET_HEADER_BYTES + NL_KALYNA_NONCE_BYTES,
        len - NL_SESSION_PACKET_HEADER_BYTES - NL_KALYNA_NONCE_BYTES);
    if (status != NL_OK) {
        status = NL_ERR_AUTH;
        goto done;
    }
    /* Autentico: segunda pasada guardando las claves saltadas. */
    memcpy(chain, recv->key, 64);
    for (i = 0; i < (size_t)(counter - recv->next); i++) {
        uint8_t skipped_key[64];
        status = chain_step(chain, skipped_key, next_chain);
        if (status != NL_OK) {
            nl_wipe(skipped_key, sizeof(skipped_key));
            goto done;
        }
        if (recv->skipped_count == NL_SESSION_MAX_SKIP) {
            /* Lleno: fuera la mas vieja, k la nueva es mas reciente. */
            size_t j;
            size_t oldest = 0;
            for (j = 1; j < recv->skipped_count; j++) {
                if (recv->skipped[j].counter <
                    recv->skipped[oldest].counter)
                    oldest = j;
            }
            nl_wipe(&recv->skipped[oldest], sizeof(recv->skipped[oldest]));
            memmove(&recv->skipped[oldest], &recv->skipped[oldest + 1],
                    (recv->skipped_count - oldest - 1) *
                        sizeof(recv->skipped[0]));
            recv->skipped_count--;
        }
        recv->skipped[recv->skipped_count].counter =
            recv->next + (int64_t)i;
        memcpy(recv->skipped[recv->skipped_count].key, skipped_key, 64);
        recv->skipped_count++;
        nl_wipe(skipped_key, sizeof(skipped_key));
        memcpy(chain, next_chain, 64);
    }
    trim_skipped(recv);
    status = chain_step(chain, message_key, next_chain);
    if (status != NL_OK) goto done;
    memcpy(recv->key, next_chain, 64);
    recv->next = counter + 1;
    status = NL_OK;
done:
    nl_wipe(message_key, sizeof(message_key));
    nl_wipe(next_chain, sizeof(next_chain));
    nl_wipe(chain, sizeof(chain));
    return status;
}

/* Cambio de epoca al autenticar el primer pakete de la cadena
 * pendiente: la recepcion actual pasa a anterior (una sola) i la
 * de envio vieja desaparece con el pendiente. */
static void switch_to_pending(nl_session *session, int64_t now)
{
    session->prev_recv = session->recv;
    session->has_prev_recv = 1;
    session->recv = session->pending.new_recv;
    memcpy(session->send_key, session->pending.new_send_key, 64);
    session->send_counter = session->pending.new_send_counter;
    memcpy(session->root, session->pending.new_root, 64);
    session->epoch = session->pending.epoch;
    session->epoch_started_at = now;
    session->epoch_messages = 0;
    memcpy(session->confirm_transcript, session->pending.transcript, 64);
    session->has_confirm_transcript = 1;
    clear_pending(session);
    session->has_last_accept = 0;
    session->last_accept_len = 0;
    nl_wipe(session->last_accept, sizeof(session->last_accept));
}

/* Epocas vivas para el route tag, en orden de prueba. */
static int route_epoch_matches(const nl_session *session, int kind,
                               const uint8_t *wire, int64_t counter)
{
    uint8_t tag[16];
    int64_t epoch;
    if (kind == 0) {
        if (!session->has_pending || !session->pending.has_new_chains)
            return 0;
        epoch = session->pending.epoch;
    } else if (kind == 1) {
        epoch = session->epoch;
    } else {
        if (!session->has_prev_recv || session->epoch < 1) return 0;
        epoch = session->epoch - 1;
    }
    if (route_tag(session, !session->initiator, epoch, counter, tag) !=
        NL_OK)
        return 0;
    return nl_ct_equal(tag, wire + 3, 16);
}

int nl_session_matches_route(const nl_session *session,
                             const uint8_t *wire, size_t len)
{
    int64_t counter;
    int kind;
    if (!session_live(session) || wire == NULL ||
        len < NL_SESSION_PACKET_HEADER_BYTES || wire[0] != 'N' ||
        wire[1] != 'X' || wire[2] != 2)
        return 0;
    counter = get_i64be(wire + 35);
    if (counter < 0) return 0;
    for (kind = 0; kind < 3; kind++) {
        if (route_epoch_matches(session, kind, wire, counter)) return 1;
    }
    return 0;
}

nl_status nl_session_open(nl_session *session, const uint8_t *wire,
                          size_t len, int64_t now, uint8_t *plain_out,
                          size_t cap, size_t *plain_len,
                          uint8_t message_id[16])
{
    int64_t counter;
    int64_t expires;
    size_t framed;
    int kind;
    int saw_replay = 0;
    int saw_too_far = 0;
    int any_tag = 0;

    if (!session_live(session) || wire == NULL || plain_out == NULL ||
        plain_len == NULL || message_id == NULL || now < 0)
        return NL_ERR_INVALID;
    *plain_len = 0;
    memset(message_id, 0, 16);
    if (len < 243 || wire[0] != 'N' || wire[1] != 'X' || wire[2] != 2)
        return NL_ERR_INVALID;
    framed = len - NL_SESSION_PACKET_HEADER_BYTES -
             NL_KALYNA_NONCE_BYTES - NL_KALYNA_TAG_BYTES;
    if (framed % NL_KALYNA_BLOCK_BYTES != 0) return NL_ERR_INVALID;
    counter = get_i64be(wire + 35);
    expires = get_i64be(wire + 43);
    if (counter < 0) return NL_ERR_INVALID;
    memcpy(message_id, wire + 19, 16);
    if (nl_session_expired(session, now)) return NL_ERR_INVALID;
    if (expires <= now) return NL_ERR_INVALID;
    if (diff_millis(expires, now) >
        (uint64_t)(NL_SESSION_TTL_MILLIS + NL_CLOCK_SKEW_MILLIS))
        return NL_ERR_INVALID;
    if (cap < framed - 4) return NL_ERR_INVALID;

    for (kind = 0; kind < 3; kind++) {
        nl_session_recv *recv;
        int tag_matches;
        int replay = 0;
        int too_far = 0;
        nl_status status;
        if (kind == 0) {
            if (!session->has_pending ||
                !session->pending.has_new_chains)
                continue;
            recv = &session->pending.new_recv;
        } else if (kind == 1) {
            recv = &session->recv;
        } else {
            if (!session->has_prev_recv) continue;
            recv = &session->prev_recv;
        }
        tag_matches = route_epoch_matches(session, kind, wire, counter);
        if (tag_matches) any_tag = 1;
        status = recv_try(recv, wire, len, counter, plain_out, cap,
                          plain_len, &replay, &too_far);
        if (status == NL_OK) {
            if (kind == 0) {
                switch_to_pending(session, now);
            } else if (kind == 1) {
                session->epoch_messages++;
            }
            return NL_OK;
        }
        *plain_len = 0;
        /* Replay o salto solo cuentan en la epoca k dice el tag,
         * si no un pakete forjado se disfrazaria de replay. */
        if (tag_matches && replay) saw_replay = 1;
        if (tag_matches && too_far) saw_too_far = 1;
    }
    if (!any_tag) return NL_ERR_AUTH;
    if (saw_replay) return NL_SESSION_REPLAY;
    if (saw_too_far) return NL_ERR_INVALID;
    return NL_ERR_AUTH;
}

void nl_session_tag_to_peer(const nl_session *session, int64_t now,
                            uint8_t tag[16])
{
    if (tag == NULL) return;
    memset(tag, 0, 16);
    if (!session_live(session)) return;
    /* El iniciador deposita en 'r' i el receptor en 'i'. */
    (void)nl_session_mailbox_tag(session->mailbox_secret, 32,
                                 session->initiator ? 'r' : 'i', now,
                                 tag);
}

void nl_session_tags_to_me(const nl_session *session, int64_t now,
                           uint8_t tags[2][16])
{
    char label;
    if (tags == NULL) return;
    memset(tags, 0, 32);
    if (!session_live(session)) return;
    label = session->initiator ? 'i' : 'r';
    (void)nl_session_mailbox_tag(session->mailbox_secret, 32, label, now,
                                 tags[0]);
    (void)nl_session_mailbox_tag(session->mailbox_secret, 32, label,
                                 now - NL_DAY_MILLIS, tags[1]);
}

/* ---- ratchet de epocas 4B --------------------------------------------- */

int nl_session_rekey_due(const nl_session *session, int64_t now, int force)
{
    if (!session_live(session) || now < 0) return 0;
    if (nl_session_expired(session, now)) return 0;
    if (session->has_pending && !pending_expired(session, now)) return 0;
    if (force) return 1;
    if (session->epoch_messages >= NL_REKEY_MESSAGE_LIMIT) return 1;
    return now > session->epoch_started_at &&
           diff_millis(now, session->epoch_started_at) >=
               (uint64_t)NL_REKEY_AGE_MILLIS;
}

nl_status nl_session_make_rekey_offer(nl_session *session, int64_t now,
                                      uint8_t *payload, size_t cap,
                                      size_t *len)
{
    uint8_t kem_coins[64];
    uint8_t kem_public[NL_MLKEM1024_PUBLIC_BYTES];
    uint8_t x_public[32];
    nl_wire_writer w;
    nl_status status;

    if (!session_live(session) || payload == NULL || len == NULL ||
        now < 0)
        return NL_ERR_INVALID;
    *len = 0;
    if (cap < NL_REKEY_OFFER_BYTES) return NL_ERR_INVALID;
    if (nl_session_expired(session, now)) return NL_ERR_INVALID;
    if (session->has_pending) {
        if (!pending_expired(session, now)) return NL_ERR_INVALID;
        clear_pending(session);
    }
    if (session->epoch == INT64_MAX) return NL_ERR_INVALID;

    status = NL_ERR_INVALID;
    if (nl_random_bytes(kem_coins, sizeof(kem_coins)) != 0) goto done;
    if (nl_random_bytes(session->pending.x25519_private, 32) != 0)
        goto done;
    status = nl_mlkem1024_keypair_from_coins(
        kem_public, session->pending.kem_private, kem_coins);
    if (status != NL_OK) goto done;
    status = nl_x25519_base(x_public, session->pending.x25519_private);
    if (status != NL_OK) goto done;

    nl_wire_init(&w, payload, cap);
    nl_wire_long(&w, session->epoch + 1);
    nl_wire_field(&w, kem_public, NL_MLKEM1024_PUBLIC_BYTES);
    nl_wire_field(&w, x_public, 32);
    status = nl_wire_finish(&w, len);
    if (status != NL_OK) goto done;

    session->pending.epoch = session->epoch + 1;
    session->pending.created_at = now;
    session->pending.offerer = 1;
    session->pending.has_private = 1;
    memset(session->pending.transcript, 0, 64);
    session->pending.has_new_chains = 0;
    session->pending.new_send_counter = 0;
    session->pending.new_recv.next = 0;
    session->pending.new_recv.skipped_count = 0;
    session->has_pending = 1;
    status = NL_OK;
done:
    nl_wipe(kem_coins, sizeof(kem_coins));
    if (status != NL_OK) {
        *len = 0;
        clear_pending(session);
    }
    return status;
}

/* Deriva raiz i cadenas de la epoca nueva desde el secreto
 * hibrido, igual en oferente i aceptante. */
static nl_status derive_epoch(const nl_session *session,
                              const uint8_t secret[64],
                              const uint8_t transcript[64], int64_t epoch,
                              uint8_t new_root[64], uint8_t new_send[64],
                              uint8_t new_recv[64])
{
    uint8_t info_bytes[256];
    size_t info_len = 0;
    uint8_t material[128];
    nl_wire_writer w;
    nl_status status;

    nl_wire_init(&w, info_bytes, sizeof(info_bytes));
    nl_wire_text(&w, "NEXUS/v3/ratchet-root");
    nl_wire_field(&w, session->session_id, 16);
    nl_wire_long(&w, epoch);
    nl_wire_field(&w, transcript, 64);
    status = nl_wire_finish(&w, &info_len);
    if (status != NL_OK) return status;
    status = nl_hkdf_sha512(new_root, 64, secret, 64, session->root, 64,
                            info_bytes, info_len);
    if (status != NL_OK) return status;
    status = hkdf_text(material, 128, new_root, 64, transcript, 64,
                       "NEXUS/v3/epoch-chains");
    if (status != NL_OK) return status;
    memcpy(new_send, material + (session->initiator ? 0 : 64), 64);
    memcpy(new_recv, material + (session->initiator ? 64 : 0), 64);
    nl_wipe(material, sizeof(material));
    return NL_OK;
}

/* Transcript del ratchet: ata sesion, epoca, oferta i aceptacion. */
static nl_status ratchet_transcript(const nl_session *session,
                                    int64_t epoch,
                                    const uint8_t offer_hash[64],
                                    const uint8_t kem_ct[1568],
                                    const uint8_t accepter_x[32],
                                    uint8_t transcript[64])
{
    uint8_t wire_bytes[2048];
    size_t wire_len = 0;
    nl_wire_writer w;
    nl_status status;
    nl_wire_init(&w, wire_bytes, sizeof(wire_bytes));
    nl_wire_text(&w, "NEXUS/v3/ratchet-transcript");
    nl_wire_field(&w, session->session_id, 16);
    nl_wire_long(&w, epoch);
    nl_wire_field(&w, offer_hash, 64);
    nl_wire_field(&w, kem_ct, NL_MLKEM1024_CIPHERTEXT_BYTES);
    nl_wire_field(&w, accepter_x, 32);
    status = nl_wire_finish(&w, &wire_len);
    if (status != NL_OK) return status;
    return nl_sha512(transcript, wire_bytes, wire_len);
}

static nl_status confirm_mac(const uint8_t root[64],
                             const uint8_t transcript[64], int role,
                             uint8_t mac[32])
{
    char info[32];
    int written = snprintf(info, sizeof(info), "NEXUS/v3/confirm/%d", role);
    if (written < 0 || (size_t)written >= sizeof(info))
        return NL_ERR_INVALID;
    return nl_hkdf_sha512(mac, 32, root, 64, transcript, 64,
                          (const uint8_t *)info, (size_t)written);
}

static nl_status write_confirm_payload(int64_t epoch, int role,
                                       const uint8_t mac[32],
                                       uint8_t *out, size_t cap,
                                       size_t *len)
{
    nl_wire_writer w;
    if (cap < NL_REKEY_CONFIRM_BYTES) return NL_ERR_INVALID;
    nl_wire_init(&w, out, cap);
    nl_wire_long(&w, epoch);
    nl_wire_byte(&w, (uint8_t)role);
    nl_wire_field(&w, mac, 32);
    return nl_wire_finish(&w, len);
}

/* Deja el pendiente derivado con las cadenas nuevas listas. */
static void commit_pending_derived(nl_session *session, int64_t epoch,
                                   int64_t created_at, int offerer,
                                   const uint8_t transcript[64],
                                   const uint8_t new_root[64],
                                   const uint8_t new_send[64],
                                   const uint8_t new_recv[64])
{
    clear_pending(session);
    session->pending.epoch = epoch;
    session->pending.created_at = created_at;
    session->pending.offerer = offerer;
    session->pending.has_private = 0;
    memcpy(session->pending.transcript, transcript, 64);
    session->pending.has_new_chains = 1;
    memcpy(session->pending.new_root, new_root, 64);
    memcpy(session->pending.new_send_key, new_send, 64);
    session->pending.new_send_counter = 0;
    memcpy(session->pending.new_recv.key, new_recv, 64);
    session->pending.new_recv.next = 0;
    session->pending.new_recv.skipped_count = 0;
    session->has_pending = 1;
}

nl_status nl_session_handle_rekey_offer(nl_session *session,
                                        const uint8_t *payload,
                                        size_t len, int64_t now,
                                        uint8_t *accept_out, size_t cap,
                                        size_t *accept_len)
{
    nl_wire_field_view f[3];
    size_t count = 0;
    int64_t epoch;
    uint8_t offer_hash[64];
    nl_sha512_ctx hash_ctx;
    uint8_t x_private[32];
    uint8_t x_public[32];
    uint8_t kem_ct[NL_MLKEM1024_CIPHERTEXT_BYTES];
    uint8_t kem_coins[32];
    uint8_t secret[64];
    uint8_t transcript[64];
    uint8_t new_root[64];
    uint8_t new_send[64];
    uint8_t new_recv[64];
    nl_wire_writer w;
    nl_status status;

    if (!session_live(session) || payload == NULL || accept_out == NULL ||
        accept_len == NULL || now < 0)
        return NL_ERR_INVALID;
    *accept_len = 0;
    if (nl_wire_split(payload, len, f, 3, NL_MLKEM1024_PUBLIC_BYTES,
                      &count) != NL_OK ||
        count != 3 || f[0].len != 8 ||
        f[1].len != NL_MLKEM1024_PUBLIC_BYTES || f[2].len != 32)
        return NL_ERR_INVALID;
    epoch = get_i64be(f[0].data);
    if (nl_session_expired(session, now)) return NL_OK;
    if (session->has_pending && pending_expired(session, now))
        clear_pending(session);

    /* Duplicada ya aceptada: misma aceptacion byte a byte. */
    if (session->has_pending && !session->pending.offerer &&
        session->pending.epoch == epoch && session->has_last_accept &&
        session->last_accept_epoch == epoch) {
        if (cap < session->last_accept_len) return NL_ERR_INVALID;
        memcpy(accept_out, session->last_accept, session->last_accept_len);
        *accept_len = session->last_accept_len;
        return NL_OK;
    }
    if (session->epoch == INT64_MAX || epoch != session->epoch + 1)
        return NL_OK;
    /* Colision de ofertas: el iniciador conserva la suya, el
     * receptor abandona la suya i acepta la del iniciador. */
    if (session->has_pending && session->pending.offerer &&
        session->initiator)
        return NL_OK;
    if (cap < NL_REKEY_ACCEPT_BYTES) return NL_ERR_INVALID;

    status = NL_ERR_INVALID;
    nl_sha512_init(&hash_ctx);
    nl_sha512_update(&hash_ctx, f[1].data, f[1].len);
    nl_sha512_update(&hash_ctx, f[2].data, f[2].len);
    nl_sha512_final(&hash_ctx, offer_hash);
    if (nl_random_bytes(x_private, sizeof(x_private)) != 0) goto done;
    if (nl_random_bytes(kem_coins, sizeof(kem_coins)) != 0) goto done;
    status = nl_x25519_base(x_public, x_private);
    if (status != NL_OK) goto done;
    status = nl_mlkem1024_encaps_with_coins(kem_ct, secret, f[1].data,
                                            kem_coins);
    if (status != NL_OK) {
        /* Oferta manipulada: se ignora sin tocar estado. */
        status = NL_OK;
        goto done;
    }
    status = nl_x25519(secret + 32, x_private, f[2].data);
    if (status != NL_OK) {
        status = NL_OK;
        goto done;
    }
    status = ratchet_transcript(session, epoch, offer_hash, kem_ct,
                                x_public, transcript);
    if (status != NL_OK) goto done;
    status = derive_epoch(session, secret, transcript, epoch, new_root,
                          new_send, new_recv);
    if (status != NL_OK) goto done;

    nl_wire_init(&w, accept_out, cap);
    nl_wire_long(&w, epoch);
    nl_wire_field(&w, kem_ct, NL_MLKEM1024_CIPHERTEXT_BYTES);
    nl_wire_field(&w, x_public, 32);
    status = nl_wire_finish(&w, accept_len);
    if (status != NL_OK) goto done;

    commit_pending_derived(session, epoch, now, 0, transcript, new_root,
                           new_send, new_recv);
    memcpy(session->last_accept, accept_out, *accept_len);
    session->last_accept_len = *accept_len;
    session->last_accept_epoch = epoch;
    session->has_last_accept = 1;
    status = NL_OK;
done:
    if (status != NL_OK) *accept_len = 0;
    nl_wipe(x_private, sizeof(x_private));
    nl_wipe(kem_coins, sizeof(kem_coins));
    nl_wipe(secret, sizeof(secret));
    nl_wipe(new_root, sizeof(new_root));
    nl_wipe(new_send, sizeof(new_send));
    nl_wipe(new_recv, sizeof(new_recv));
    return status;
}

nl_status nl_session_handle_rekey_accept(nl_session *session,
                                         const uint8_t *payload,
                                         size_t len, int64_t now,
                                         uint8_t *confirm_out,
                                         size_t cap, size_t *confirm_len)
{
    nl_wire_field_view f[3];
    size_t count = 0;
    int64_t epoch;
    uint8_t offer_hash[64];
    uint8_t offer_x_public[32];
    uint8_t secret[64];
    uint8_t transcript[64];
    uint8_t new_root[64];
    uint8_t new_send[64];
    uint8_t new_recv[64];
    uint8_t mac[32];
    int64_t pending_created_at;
    nl_status status;

    if (!session_live(session) || payload == NULL || confirm_out == NULL ||
        confirm_len == NULL || now < 0)
        return NL_ERR_INVALID;
    *confirm_len = 0;
    if (nl_wire_split(payload, len, f, 3, NL_MLKEM1024_CIPHERTEXT_BYTES,
                      &count) != NL_OK ||
        count != 3 || f[0].len != 8 ||
        f[1].len != NL_MLKEM1024_CIPHERTEXT_BYTES || f[2].len != 32)
        return NL_ERR_INVALID;
    epoch = get_i64be(f[0].data);
    if (nl_session_expired(session, now)) return NL_OK;
    if (session->has_pending && pending_expired(session, now))
        clear_pending(session);
    /* Solo el oferente con pendiente sin derivar procesa esto; la
     * duplicada ya derivada se ignora sin re-confirmar. */
    if (!session->has_pending || !session->pending.offerer ||
        session->pending.epoch != epoch ||
        session->pending.has_new_chains || !session->pending.has_private)
        return NL_OK;
    if (cap < NL_REKEY_CONFIRM_BYTES) return NL_ERR_INVALID;

    /* El offerHash se recalcula de nuestras efimeras, k es lo k el
     * aceptante vio en la oferta. */
    status = NL_ERR_INVALID;
    {
        /* La publica ML-KEM va dentro de la privada (formato FIPS
         * 203: dk = dkPKE || ek || H(ek) || z), asi k se saca de
         * ai sin guardar otra copia. */
        const uint8_t *ek = session->pending.kem_private + 1536;
        nl_sha512_ctx hash_ctx;
        nl_sha512_init(&hash_ctx);
        nl_sha512_update(&hash_ctx, ek, NL_MLKEM1024_PUBLIC_BYTES);
        status = nl_x25519_base(offer_x_public,
                                session->pending.x25519_private);
        if (status != NL_OK) goto done;
        nl_sha512_update(&hash_ctx, offer_x_public, 32);
        nl_sha512_final(&hash_ctx, offer_hash);
    }
    status = nl_mlkem1024_decaps(secret, session->pending.kem_private,
                                 f[1].data);
    if (status != NL_OK) {
        status = NL_OK;
        goto done;
    }
    status = nl_x25519(secret + 32, session->pending.x25519_private,
                       f[2].data);
    if (status != NL_OK) {
        /* Aceptacion manipulada: se conserva el pendiente genuino. */
        status = NL_OK;
        goto done;
    }
    status = ratchet_transcript(session, epoch, offer_hash, f[1].data,
                                f[2].data, transcript);
    if (status != NL_OK) goto done;
    status = derive_epoch(session, secret, transcript, epoch, new_root,
                          new_send, new_recv);
    if (status != NL_OK) goto done;
    status = confirm_mac(new_root, transcript, 1, mac);
    if (status != NL_OK) goto done;
    status = write_confirm_payload(epoch, 1, mac, confirm_out, cap,
                                   confirm_len);
    if (status != NL_OK) goto done;
    pending_created_at = session->pending.created_at;
    commit_pending_derived(session, epoch, pending_created_at, 1,
                           transcript, new_root, new_send, new_recv);
    status = NL_OK;
done:
    if (status != NL_OK) *confirm_len = 0;
    nl_wipe(secret, sizeof(secret));
    nl_wipe(new_root, sizeof(new_root));
    nl_wipe(new_send, sizeof(new_send));
    nl_wipe(new_recv, sizeof(new_recv));
    return status;
}

nl_status nl_session_verify_rekey_confirm(nl_session *session,
                                          const uint8_t *payload,
                                          size_t len, uint8_t *ack_out,
                                          size_t cap, size_t *ack_len)
{
    nl_wire_field_view f[3];
    size_t count = 0;
    int64_t epoch;
    int role;
    uint8_t mac[32];
    nl_status status;

    if (!session_live(session) || payload == NULL || ack_out == NULL ||
        ack_len == NULL)
        return NL_ERR_INVALID;
    *ack_len = 0;
    if (nl_wire_split(payload, len, f, 3, 64, &count) != NL_OK ||
        count != 3 || f[0].len != 8 || f[1].len != 1 || f[2].len != 32)
        return NL_ERR_INVALID;
    epoch = get_i64be(f[0].data);
    role = f[1].data[0];
    /* Solo tras abrir el pakete k izo el cambio: la epoca ya es la
     * actual i el transcript quedo guardado al cambiar. */
    if (epoch != session->epoch || !session->has_confirm_transcript)
        return NL_ERR_INVALID;
    status = confirm_mac(session->root, session->confirm_transcript, role,
                         mac);
    if (status != NL_OK) return status;
    if (!nl_ct_equal(mac, f[2].data, 32)) {
        nl_wipe(mac, sizeof(mac));
        return NL_ERR_AUTH;
    }
    nl_wipe(mac, sizeof(mac));
    if (role == 1) {
        status = confirm_mac(session->root, session->confirm_transcript, 2,
                             mac);
        if (status != NL_OK) return status;
        status = write_confirm_payload(epoch, 2, mac, ack_out, cap,
                                       ack_len);
        nl_wipe(mac, sizeof(mac));
        return status;
    }
    /* Rol 2 (o cualquiera con MAC valido para su rol, como en
     * Android): fin del ratchet. */
    nl_wipe(session->confirm_transcript,
            sizeof(session->confirm_transcript));
    session->has_confirm_transcript = 0;
    return NL_OK;
}

/* ---- export / restore --------------------------------------------------- */

/* Saltadas en crudo: long(contador) || clave64 por entrada. */
static size_t skipped_raw(const nl_session_recv *recv, uint8_t *out)
{
    size_t i;
    for (i = 0; i < recv->skipped_count; i++) {
        put_i64be(out + i * 72, recv->skipped[i].counter);
        memcpy(out + i * 72 + 8, recv->skipped[i].key, 64);
    }
    return recv->skipped_count * 72;
}

/* recvBytes = Wire(clave, long(siguiente), saltadas). */
static nl_status build_recv_bytes(const nl_session_recv *recv, uint8_t *out,
                                  size_t cap, size_t *len)
{
    uint8_t raw[NL_SKIPPED_RAW_MAX];
    size_t raw_len = skipped_raw(recv, raw);
    nl_wire_writer w;
    nl_wire_init(&w, out, cap);
    nl_wire_field(&w, recv->key, 64);
    nl_wire_long(&w, recv->next);
    nl_wire_field(&w, raw, raw_len);
    nl_wipe(raw, sizeof(raw));
    return nl_wire_finish(&w, len);
}

/* pendingBytes de 9 campos, tal cual Session.export. */
static nl_status build_pending_bytes(const nl_session *session, uint8_t *out,
                                     size_t cap, size_t *len)
{
    const nl_session_pending *pending = &session->pending;
    uint8_t new_send_bytes[128];
    size_t new_send_len = 0;
    uint8_t new_recv_bytes[NL_RECV_BYTES_MAX];
    size_t new_recv_len = 0;
    nl_wire_writer w;
    nl_status status;

    if (pending->has_new_chains) {
        nl_wire_init(&w, new_send_bytes, sizeof(new_send_bytes));
        nl_wire_field(&w, pending->new_send_key, 64);
        nl_wire_long(&w, pending->new_send_counter);
        status = nl_wire_finish(&w, &new_send_len);
        if (status != NL_OK) return status;
        status = build_recv_bytes(&pending->new_recv, new_recv_bytes,
                                  sizeof(new_recv_bytes), &new_recv_len);
        if (status != NL_OK) return status;
    }
    nl_wire_init(&w, out, cap);
    nl_wire_long(&w, pending->epoch);
    nl_wire_long(&w, pending->created_at);
    nl_wire_byte(&w, pending->offerer ? 1 : 0);
    if (pending->has_private) {
        nl_wire_field(&w, pending->kem_private,
                      NL_MLKEM1024_PRIVATE_BYTES);
        nl_wire_field(&w, pending->x25519_private, 32);
    } else {
        nl_wire_field(&w, NULL, 0);
        nl_wire_field(&w, NULL, 0);
    }
    nl_wire_field(&w, pending->transcript, 64);
    if (pending->has_new_chains) {
        nl_wire_field(&w, pending->new_root, 64);
        nl_wire_field(&w, new_send_bytes, new_send_len);
        nl_wire_field(&w, new_recv_bytes, new_recv_len);
    } else {
        nl_wire_field(&w, NULL, 0);
        nl_wire_field(&w, NULL, 0);
        nl_wire_field(&w, NULL, 0);
    }
    status = nl_wire_finish(&w, len);
    nl_wipe(new_send_bytes, sizeof(new_send_bytes));
    nl_wipe(new_recv_bytes, sizeof(new_recv_bytes));
    return status;
}

nl_status nl_session_export(const nl_session *session, uint8_t *out,
                            size_t cap, size_t *len)
{
    uint8_t raw[NL_SKIPPED_RAW_MAX];
    size_t raw_len;
    size_t nested_len = 0;
    nl_wire_writer w;
    nl_status status;

    if (!session_live(session) || out == NULL || len == NULL)
        return NL_ERR_INVALID;
    *len = 0;
    nl_wire_init(&w, out, cap);
    nl_wire_field(&w, session->session_id, 16);
    nl_wire_field(&w, session->send_key, 64);
    nl_wire_field(&w, session->recv.key, 64);
    nl_wire_field(&w, session->mailbox_secret, 32);
    nl_wire_byte(&w, session->initiator ? 1 : 0);
    nl_wire_long(&w, session->created_at);
    nl_wire_long(&w, session->send_counter);
    nl_wire_long(&w, session->recv.next);
    raw_len = skipped_raw(&session->recv, raw);
    nl_wire_field(&w, raw, raw_len);
    nl_wipe(raw, sizeof(raw));
    nl_wire_long(&w, session->epoch);
    nl_wire_field(&w, session->root, 64);
    nl_wire_long(&w, session->epoch_started_at);
    nl_wire_long(&w, session->epoch_messages);
    if (session->has_prev_recv) {
        status = build_recv_bytes(&session->prev_recv, export_scratch,
                                  sizeof(export_scratch), &nested_len);
        if (status != NL_OK) return status;
        nl_wire_field(&w, export_scratch, nested_len);
    } else {
        nl_wire_field(&w, NULL, 0);
    }
    if (session->has_pending) {
        status = build_pending_bytes(session, export_scratch,
                                     sizeof(export_scratch), &nested_len);
        if (status != NL_OK) return status;
        nl_wire_field(&w, export_scratch, nested_len);
    } else {
        nl_wire_field(&w, NULL, 0);
    }
    if (session->has_confirm_transcript) {
        nl_wire_field(&w, session->confirm_transcript, 64);
    } else {
        nl_wire_field(&w, NULL, 0);
    }
    if (session->has_last_accept) {
        nl_wire_writer nested;
        nl_wire_init(&nested, export_scratch, sizeof(export_scratch));
        nl_wire_long(&nested, session->last_accept_epoch);
        nl_wire_field(&nested, session->last_accept,
                      session->last_accept_len);
        status = nl_wire_finish(&nested, &nested_len);
        if (status != NL_OK) return status;
        nl_wire_field(&w, export_scratch, nested_len);
    } else {
        nl_wire_field(&w, NULL, 0);
    }
    status = nl_wire_finish(&w, len);
    nl_wipe(export_scratch, sizeof(export_scratch));
    if (status != NL_OK) *len = 0;
    return status;
}

/* Parsea las saltadas en crudo validando contadores. */
static nl_status parse_skipped(const uint8_t *data, size_t len,
                               int64_t next, nl_session_recv *recv)
{
    size_t count;
    size_t i;
    size_t j;
    if (len % 72 != 0) return NL_ERR_INVALID;
    count = len / 72;
    if (count > NL_SESSION_MAX_SKIP) return NL_ERR_INVALID;
    recv->skipped_count = count;
    for (i = 0; i < count; i++) {
        int64_t counter = get_i64be(data + i * 72);
        if (counter < 0 || counter >= next) return NL_ERR_INVALID;
        for (j = 0; j < i; j++) {
            if (recv->skipped[j].counter == counter)
                return NL_ERR_INVALID;
        }
        recv->skipped[i].counter = counter;
        memcpy(recv->skipped[i].key, data + i * 72 + 8, 64);
    }
    return NL_OK;
}

static nl_status parse_recv_bytes(const uint8_t *data, size_t len,
                                  nl_session_recv *recv)
{
    nl_wire_field_view f[3];
    size_t count = 0;
    if (nl_wire_split(data, len, f, 3, NL_SKIPPED_RAW_MAX, &count) !=
            NL_OK ||
        count != 3 || f[0].len != 64 || f[1].len != 8)
        return NL_ERR_INVALID;
    memcpy(recv->key, f[0].data, 64);
    recv->next = get_i64be(f[1].data);
    if (recv->next < 0) return NL_ERR_INVALID;
    return parse_skipped(f[2].data, f[2].len, recv->next, recv);
}

static nl_status parse_pending_bytes(nl_session *session,
                                     const uint8_t *data, size_t len)
{
    nl_wire_field_view f[9];
    size_t count = 0;
    nl_session_pending *pending = &session->pending;
    nl_status status;

    if (nl_wire_split(data, len, f, 9, NL_RECV_BYTES_MAX, &count) !=
            NL_OK ||
        count != 9 || f[0].len != 8 || f[1].len != 8 || f[2].len != 1 ||
        f[5].len != 64)
        return NL_ERR_INVALID;
    pending->epoch = get_i64be(f[0].data);
    pending->created_at = get_i64be(f[1].data);
    if (pending->epoch != session->epoch + 1 || pending->created_at < 0 ||
        f[2].data[0] > 1)
        return NL_ERR_INVALID;
    pending->offerer = f[2].data[0];
    /* Privadas: las dos o ninguna. */
    if (f[3].len == NL_MLKEM1024_PRIVATE_BYTES && f[4].len == 32) {
        memcpy(pending->kem_private, f[3].data,
               NL_MLKEM1024_PRIVATE_BYTES);
        memcpy(pending->x25519_private, f[4].data, 32);
        pending->has_private = 1;
    } else if (f[3].len != 0 || f[4].len != 0) {
        return NL_ERR_INVALID;
    }
    memcpy(pending->transcript, f[5].data, 64);
    /* Raiz nueva i cadenas van juntas o no va ninguna. */
    if (f[6].len == 64 && f[7].len != 0 && f[8].len != 0) {
        nl_wire_field_view send_f[2];
        size_t send_count = 0;
        memcpy(pending->new_root, f[6].data, 64);
        if (nl_wire_split(f[7].data, f[7].len, send_f, 2, 64,
                          &send_count) != NL_OK ||
            send_count != 2 || send_f[0].len != 64 ||
            send_f[1].len != 8)
            return NL_ERR_INVALID;
        memcpy(pending->new_send_key, send_f[0].data, 64);
        pending->new_send_counter = get_i64be(send_f[1].data);
        if (pending->new_send_counter < 0) return NL_ERR_INVALID;
        status = parse_recv_bytes(f[8].data, f[8].len,
                                  &pending->new_recv);
        if (status != NL_OK) return status;
        pending->has_new_chains = 1;
    } else if (f[6].len != 0 || f[7].len != 0 || f[8].len != 0) {
        return NL_ERR_INVALID;
    }
    /* Sin derivar solo vale el oferente con sus privadas; el
     * aceptante deriva en el acto i nunca keda a medias. */
    if (!pending->has_new_chains &&
        (!pending->offerer || !pending->has_private))
        return NL_ERR_INVALID;
    session->has_pending = 1;
    return NL_OK;
}

nl_status nl_session_restore(nl_session *session, const uint8_t *data,
                             size_t len)
{
    nl_wire_field_view f[17];
    size_t count = 0;
    nl_status status = NL_ERR_INVALID;

    if (session == NULL || data == NULL) return NL_ERR_INVALID;
    if (nl_wire_split(data, len, f, 17, NL_SESSION_EXPORT_MAX, &count) !=
            NL_OK ||
        (count != 17 && count != 9))
        return NL_ERR_INVALID;
    if (f[0].len != 16 || f[1].len != 64 || f[2].len != 64 ||
        f[3].len != 32 || f[4].len != 1 || f[4].data[0] > 1 ||
        f[5].len != 8 || f[6].len != 8 || f[7].len != 8)
        return NL_ERR_INVALID;

    nl_session_wipe(session);
    memcpy(session->session_id, f[0].data, 16);
    memcpy(session->send_key, f[1].data, 64);
    memcpy(session->recv.key, f[2].data, 64);
    memcpy(session->mailbox_secret, f[3].data, 32);
    session->initiator = f[4].data[0];
    session->created_at = get_i64be(f[5].data);
    session->send_counter = get_i64be(f[6].data);
    session->recv.next = get_i64be(f[7].data);
    if (session->created_at < 0 || session->send_counter < 0 ||
        session->recv.next < 0)
        goto done;
    status = parse_skipped(f[8].data, f[8].len, session->recv.next,
                           &session->recv);
    if (status != NL_OK) goto done;

    if (count == 9) {
        /* Legacy 4A: epoca 0 i raiz derivada del secreto de buzon. */
        session->epoch = 0;
        session->epoch_started_at = session->created_at;
        session->epoch_messages = 0;
        status = hkdf_text(session->root, 64, session->mailbox_secret, 32,
                           session->session_id, 16,
                           "NEXUS/v3/legacy-root");
        if (status != NL_OK) goto done;
        session->active = 1;
        return NL_OK;
    }

    if (f[9].len != 8 || f[10].len != 64 || f[11].len != 8 ||
        f[12].len != 8) {
        status = NL_ERR_INVALID;
        goto done;
    }
    session->epoch = get_i64be(f[9].data);
    memcpy(session->root, f[10].data, 64);
    session->epoch_started_at = get_i64be(f[11].data);
    session->epoch_messages = get_i64be(f[12].data);
    if (session->epoch < 0 || session->epoch == INT64_MAX ||
        session->epoch_started_at < 0 ||
        session->epoch_messages < 0) {
        status = NL_ERR_INVALID;
        goto done;
    }
    if (f[13].len != 0) {
        status = parse_recv_bytes(f[13].data, f[13].len,
                                  &session->prev_recv);
        if (status != NL_OK) goto done;
        session->has_prev_recv = 1;
    }
    if (f[14].len != 0) {
        status = parse_pending_bytes(session, f[14].data, f[14].len);
        if (status != NL_OK) goto done;
    }
    if (f[15].len == 64) {
        memcpy(session->confirm_transcript, f[15].data, 64);
        session->has_confirm_transcript = 1;
    } else if (f[15].len != 0) {
        status = NL_ERR_INVALID;
        goto done;
    }
    if (f[16].len != 0) {
        nl_wire_field_view accept_f[2];
        size_t accept_count = 0;
        if (nl_wire_split(f[16].data, f[16].len, accept_f, 2,
                          NL_REKEY_ACCEPT_BYTES, &accept_count) != NL_OK ||
            accept_count != 2 || accept_f[0].len != 8 ||
            accept_f[1].len != NL_REKEY_ACCEPT_BYTES) {
            status = NL_ERR_INVALID;
            goto done;
        }
        session->last_accept_epoch = get_i64be(accept_f[0].data);
        if (session->last_accept_epoch < 0) {
            status = NL_ERR_INVALID;
            goto done;
        }
        memcpy(session->last_accept, accept_f[1].data, accept_f[1].len);
        session->last_accept_len = accept_f[1].len;
        session->has_last_accept = 1;
    }
    session->active = 1;
    return NL_OK;
done:
    nl_session_wipe(session);
    return status;
}
