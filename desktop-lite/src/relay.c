/* SPDX-License-Identifier: CC0-1.0
 * Cliente del rele v3, byte a byte como RelayClient.kt tras la 5D3.
 * Opcodes: PUT=1, FETCH sin reclamar=3 (copias, no lo usa la CLI),
 * CLAIM=7, FETCH2=8, DELETE2=9. Los v2 (4/5/6) estan muertos i aki
 * ni se conocen: claim/fetch/delete van firmados con la clave efimera
 * del buzon, nunca con la identidad. */
#include "nexus_lite/relay.h"

#include <string.h>

#define NL_OP_PUT 1
#define NL_OP_CLAIM 7
#define NL_OP_FETCH2 8
#define NL_OP_DELETE2 9
#define NL_DAY_MILLIS 86400000LL
/* Lo firmado mas grande: delete con 512 secuencias. */
#define NL_SIGNED_MAX (1024u + NL_MAX_DELETE_SEQS * 12u)
/* Peticion mas grande sin blob: delete con 512 secuencias. */
#define NL_REQUEST_MAX (256u + NL_MAX_DELETE_SEQS * 8u)

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void put_u64(uint8_t *p, uint64_t v)
{
    put_u32(p, (uint32_t)(v >> 32));
    put_u32(p + 4, (uint32_t)v);
}

static uint32_t get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t get_u64(const uint8_t *p)
{
    return ((uint64_t)get_u32(p) << 32) | (uint64_t)get_u32(p + 4);
}

/* Wire.concat de Kotlin: cada campo con prefijo de longitud BE32. */
static size_t wire_field(uint8_t *out, const uint8_t *data, size_t len)
{
    put_u32(out, (uint32_t)len);
    if (len > 0) memcpy(out + 4, data, len);
    return 4 + len;
}

static size_t wire_text(uint8_t *out, const char *text)
{
    return wire_field(out, (const uint8_t *)text, strlen(text));
}

nl_status nl_relay_parse_addr(const char *text, nl_relay_addr *out)
{
    const char *host;
    const char *colon;
    size_t host_len;
    long port = 0;
    const char *p;

    if (text == NULL || out == NULL) return NL_ERR_INVALID;
    if (strncmp(text, "relay:", 6) != 0) return NL_ERR_INVALID;
    host = text + 6;
    colon = strrchr(host, ':');
    if (colon == NULL || colon == host) return NL_ERR_INVALID;
    host_len = (size_t)(colon - host);
    if (host_len > NL_RELAY_HOST_MAX) return NL_ERR_INVALID;
    for (p = colon + 1; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') return NL_ERR_INVALID;
        port = port * 10 + (*p - '0');
        if (port > 65535) return NL_ERR_INVALID;
    }
    if (port < 1 || colon[1] == '\0') return NL_ERR_INVALID;
    memset(out, 0, sizeof(*out));
    memcpy(out->host, host, host_len);
    out->port = (uint16_t)port;
    /* relay_id = "host:puerto" sin ceros a la izquierda, como Kotlin. */
    memcpy(out->relay_id, host, host_len);
    {
        char digits[8];
        size_t n = 0;
        long v = port;
        size_t at = host_len;
        while (v > 0) {
            digits[n++] = (char)('0' + (v % 10));
            v /= 10;
        }
        out->relay_id[at++] = ':';
        while (n > 0) out->relay_id[at++] = digits[--n];
        out->relay_id[at] = '\0';
    }
    return NL_OK;
}

nl_status nl_inbox_tag(const uint8_t identity_public[NL_ED25519_PUBLIC_BYTES],
                       int64_t time_millis, uint8_t out_tag[NL_TAG_BYTES])
{
    /* "NEXUS/v3/inbox/<dia>" en decimal, sin relleno, como el Kotlin. */
    char info[48];
    const char *prefix = "NEXUS/v3/inbox/";
    size_t at = strlen(prefix);
    int64_t day = time_millis / NL_DAY_MILLIS;
    char digits[24];
    size_t n = 0;
    nl_sha512_ctx ctx;
    uint8_t digest[NL_SHA512_BYTES];

    if (identity_public == NULL || out_tag == NULL) return NL_ERR_INVALID;
    memcpy(info, prefix, at);
    if (day < 0) {
        info[at++] = '-';
        day = -day;
    }
    if (day == 0) digits[n++] = '0';
    while (day > 0) {
        digits[n++] = (char)('0' + (day % 10));
        day /= 10;
    }
    while (n > 0) info[at++] = digits[--n];

    nl_sha512_init(&ctx);
    nl_sha512_update(&ctx, (const uint8_t *)info, at);
    nl_sha512_update(&ctx, identity_public, NL_ED25519_PUBLIC_BYTES);
    nl_sha512_final(&ctx, digest);
    memcpy(out_tag, digest, NL_TAG_BYTES);
    nl_wipe(digest, sizeof(digest));
    return NL_OK;
}

nl_status nl_session_mailbox_tag(const uint8_t *mailbox_secret,
                                 size_t mailbox_secret_len, char label,
                                 int64_t time_millis,
                                 uint8_t out_tag[NL_TAG_BYTES])
{
    char info[48];
    const char *prefix = "NEXUS/v1/mailbox/";
    size_t at = strlen(prefix);
    int64_t day = time_millis / NL_DAY_MILLIS;
    char digits[24];
    size_t n = 0;

    if (mailbox_secret == NULL || mailbox_secret_len == 0 || out_tag == NULL)
        return NL_ERR_INVALID;
    if (label != 'i' && label != 'r') return NL_ERR_INVALID;
    memcpy(info, prefix, at);
    info[at++] = label;
    info[at++] = '/';
    if (day < 0) {
        info[at++] = '-';
        day = -day;
    }
    if (day == 0) digits[n++] = '0';
    while (day > 0) {
        digits[n++] = (char)('0' + (day % 10));
        day /= 10;
    }
    while (n > 0) info[at++] = digits[--n];
    /* Sal vacia: Hkdf.kt con ByteArray(0) equivale a ceros (RFC 5869). */
    return nl_hkdf_sha512(out_tag, NL_TAG_BYTES, mailbox_secret,
                          mailbox_secret_len, NULL, 0,
                          (const uint8_t *)info, at);
}

nl_status nl_relay_claim_seed(const uint8_t identity_seed[NL_ED25519_SEED_BYTES],
                              const uint8_t tag[NL_TAG_BYTES],
                              uint8_t out_seed[NL_ED25519_SEED_BYTES],
                              uint8_t out_public[NL_ED25519_PUBLIC_BYTES])
{
    nl_status st;
    if (identity_seed == NULL || tag == NULL || out_seed == NULL)
        return NL_ERR_INVALID;
    st = nl_hkdf_sha512(out_seed, NL_ED25519_SEED_BYTES, identity_seed,
                        NL_ED25519_SEED_BYTES, tag, NL_TAG_BYTES,
                        (const uint8_t *)"NEXUS/v3/relay-claim-key", 24);
    if (st != NL_OK) return st;
    if (out_public != NULL) {
        st = nl_ed25519_public_from_seed(out_public, out_seed);
        if (st != NL_OK) nl_wipe(out_seed, NL_ED25519_SEED_BYTES);
    }
    return st;
}

/* Firma lo firmado i monta la peticion: op || tag || cuerpo || sig.
 * El cuerpo ya trae relayIdLen+relayId donde toca segun cada opcode. */
static nl_status signed_call(nl_transport_fn call, void *ctx,
                             const nl_relay_addr *addr, uint8_t op,
                             const uint8_t tag[NL_TAG_BYTES],
                             const uint8_t claim_seed[NL_ED25519_SEED_BYTES],
                             const uint8_t *signed_data, size_t signed_len,
                             const uint8_t *body, size_t body_len,
                             uint8_t *reply, size_t reply_cap,
                             size_t *reply_len)
{
    static uint8_t request[NL_REQUEST_MAX];
    uint8_t signature[NL_ED25519_SIGNATURE_BYTES];
    size_t at = 0;
    nl_status st;

    if (1 + NL_TAG_BYTES + body_len + sizeof(signature) > sizeof(request))
        return NL_ERR_INVALID;
    st = nl_ed25519_sign(signature, claim_seed, signed_data, signed_len);
    if (st != NL_OK) return st;
    request[at++] = op;
    memcpy(request + at, tag, NL_TAG_BYTES);
    at += NL_TAG_BYTES;
    if (body_len > 0) memcpy(request + at, body, body_len);
    at += body_len;
    memcpy(request + at, signature, sizeof(signature));
    at += sizeof(signature);
    if (call(ctx, addr, request, at, reply, reply_cap, reply_len) != 0)
        return NL_ERR_AUTH;
    if (*reply_len < 1 || reply[0] != 0) return NL_ERR_AUTH;
    return NL_OK;
}

nl_status nl_relay_put(nl_transport_fn call, void *ctx,
                       const nl_relay_addr *addr,
                       const uint8_t tag[NL_TAG_BYTES], int32_t ttl_seconds,
                       const uint8_t *blob, size_t blob_len)
{
    static uint8_t request[1 + NL_TAG_BYTES + 4 + NL_MAX_BLOB_BYTES];
    uint8_t reply[64];
    size_t reply_len = 0;
    size_t at = 0;

    if (call == NULL || addr == NULL || tag == NULL || blob == NULL)
        return NL_ERR_INVALID;
    if (blob_len == 0 || blob_len > NL_MAX_BLOB_BYTES) return NL_ERR_INVALID;
    request[at++] = NL_OP_PUT;
    memcpy(request + at, tag, NL_TAG_BYTES);
    at += NL_TAG_BYTES;
    put_u32(request + at, (uint32_t)ttl_seconds);
    at += 4;
    memcpy(request + at, blob, blob_len);
    at += blob_len;
    if (call(ctx, addr, request, at, reply, sizeof(reply), &reply_len) != 0)
        return NL_ERR_AUTH;
    if (reply_len < 1 || reply[0] != 0) return NL_ERR_AUTH;
    return NL_OK;
}

nl_status nl_relay_claim(nl_transport_fn call, void *ctx,
                         const nl_relay_addr *addr,
                         const uint8_t tag[NL_TAG_BYTES],
                         const uint8_t claim_seed[NL_ED25519_SEED_BYTES],
                         int64_t expiry_millis)
{
    uint8_t owner[NL_ED25519_PUBLIC_BYTES];
    uint8_t signed_data[512];
    uint8_t body[256];
    uint8_t reply[64];
    size_t reply_len = 0;
    size_t sat = 0;
    size_t bat = 0;
    size_t relay_id_len;
    nl_status st;

    if (call == NULL || addr == NULL || tag == NULL || claim_seed == NULL)
        return NL_ERR_INVALID;
    st = nl_ed25519_public_from_seed(owner, claim_seed);
    if (st != NL_OK) return st;
    relay_id_len = strlen(addr->relay_id);

    sat += wire_text(signed_data + sat, "NEXUS/v3/relay-claim");
    sat += wire_field(signed_data + sat, tag, NL_TAG_BYTES);
    sat += wire_field(signed_data + sat, owner, sizeof(owner));
    {
        uint8_t expiry[8];
        put_u64(expiry, (uint64_t)expiry_millis);
        sat += wire_field(signed_data + sat, expiry, sizeof(expiry));
    }
    sat += wire_field(signed_data + sat, (const uint8_t *)addr->relay_id,
                      relay_id_len);

    memcpy(body + bat, owner, sizeof(owner));
    bat += sizeof(owner);
    put_u64(body + bat, (uint64_t)expiry_millis);
    bat += 8;
    body[bat++] = (uint8_t)relay_id_len;
    memcpy(body + bat, addr->relay_id, relay_id_len);
    bat += relay_id_len;

    st = signed_call(call, ctx, addr, NL_OP_CLAIM, tag, claim_seed,
                     signed_data, sat, body, bat, reply, sizeof(reply),
                     &reply_len);
    nl_wipe(signed_data, sizeof(signed_data));
    return st;
}

nl_status nl_relay_fetch2(nl_transport_fn call, void *ctx,
                          const nl_relay_addr *addr,
                          const uint8_t tag[NL_TAG_BYTES],
                          const uint8_t claim_seed[NL_ED25519_SEED_BYTES],
                          uint64_t after_seq, int64_t now_millis,
                          const uint8_t nonce[16],
                          uint8_t *reply, size_t reply_cap,
                          size_t *reply_len, nl_relay_page *page)
{
    uint8_t signed_data[512];
    uint8_t body[256];
    size_t sat = 0;
    size_t bat = 0;
    size_t relay_id_len;
    size_t pos;
    size_t fields = 0;
    nl_status st;

    if (call == NULL || addr == NULL || tag == NULL || claim_seed == NULL ||
        nonce == NULL || reply == NULL || reply_len == NULL || page == NULL)
        return NL_ERR_INVALID;
    if (reply_cap > NL_MAX_REPLY_BYTES) reply_cap = NL_MAX_REPLY_BYTES;
    relay_id_len = strlen(addr->relay_id);

    sat += wire_text(signed_data + sat, "NEXUS/v3/relay-fetch");
    sat += wire_field(signed_data + sat, tag, NL_TAG_BYTES);
    {
        uint8_t tmp[8];
        put_u64(tmp, after_seq);
        sat += wire_field(signed_data + sat, tmp, 8);
        put_u32(tmp, NL_FETCH_LIMIT_BYTES);
        sat += wire_field(signed_data + sat, tmp, 4);
        put_u64(tmp, (uint64_t)now_millis);
        sat += wire_field(signed_data + sat, tmp, 8);
    }
    sat += wire_field(signed_data + sat, nonce, 16);
    sat += wire_field(signed_data + sat, (const uint8_t *)addr->relay_id,
                      relay_id_len);

    put_u64(body + bat, after_seq);
    bat += 8;
    put_u32(body + bat, NL_FETCH_LIMIT_BYTES);
    bat += 4;
    put_u64(body + bat, (uint64_t)now_millis);
    bat += 8;
    memcpy(body + bat, nonce, 16);
    bat += 16;
    body[bat++] = (uint8_t)relay_id_len;
    memcpy(body + bat, addr->relay_id, relay_id_len);
    bat += relay_id_len;

    st = signed_call(call, ctx, addr, NL_OP_FETCH2, tag, claim_seed,
                     signed_data, sat, body, bat, reply, reply_cap, reply_len);
    nl_wipe(signed_data, sizeof(signed_data));
    if (st != NL_OK) return st;

    /* Respuesta: 0 || concat(cursor, hasMore, concat(seq, blob)...).
     * Se valida entera antes de entregar nada: un rele chungo no nos
     * cuela longitudes imposibles. */
    pos = 1;
    page->cursor = after_seq;
    page->has_more = 0;
    page->count = 0;
    while (pos < *reply_len) {
        uint32_t len;
        if (*reply_len - pos < 4) return NL_ERR_INVALID;
        len = get_u32(reply + pos);
        pos += 4;
        if (len > *reply_len - pos) return NL_ERR_INVALID;
        if (fields == 0) {
            if (len != 8) return NL_ERR_INVALID;
            page->cursor = get_u64(reply + pos);
        } else if (fields == 1) {
            page->has_more = (len > 0 && reply[pos] == 1) ? 1 : 0;
        } else {
            /* Cada entrada es concat(seq, blob): dos campos dentro. */
            size_t inner = pos;
            size_t end = pos + len;
            int part;
            for (part = 0; part < 2; part++) {
                uint32_t inner_len;
                if (end - inner < 4) return NL_ERR_INVALID;
                inner_len = get_u32(reply + inner);
                inner += 4;
                if (inner_len > end - inner) return NL_ERR_INVALID;
                if (part == 0 && inner_len != 8) return NL_ERR_INVALID;
                if (part == 1 && inner_len > NL_MAX_BLOB_BYTES)
                    return NL_ERR_INVALID;
                inner += inner_len;
            }
            if (inner != end) return NL_ERR_INVALID;
            page->count++;
        }
        pos += len;
        fields++;
    }
    if (fields < 2 || pos != *reply_len) return NL_ERR_INVALID;
    return NL_OK;
}

nl_status nl_relay_page_blob(const uint8_t *reply, size_t reply_len,
                             size_t index, uint64_t *out_seq,
                             const uint8_t **out_data, size_t *out_len)
{
    size_t pos = 1;
    size_t fields = 0;

    if (reply == NULL || out_seq == NULL || out_data == NULL || out_len == NULL)
        return NL_ERR_INVALID;
    while (pos < reply_len) {
        uint32_t len;
        if (reply_len - pos < 4) return NL_ERR_INVALID;
        len = get_u32(reply + pos);
        pos += 4;
        if (len > reply_len - pos) return NL_ERR_INVALID;
        if (fields >= 2 && fields - 2 == index) {
            size_t inner = pos;
            uint32_t seq_len = get_u32(reply + inner);
            inner += 4;
            if (seq_len != 8) return NL_ERR_INVALID;
            *out_seq = get_u64(reply + inner);
            inner += 8;
            *out_len = get_u32(reply + inner);
            inner += 4;
            *out_data = reply + inner;
            return NL_OK;
        }
        pos += len;
        fields++;
    }
    return NL_ERR_INVALID;
}

nl_status nl_relay_delete2(nl_transport_fn call, void *ctx,
                           const nl_relay_addr *addr,
                           const uint8_t tag[NL_TAG_BYTES],
                           const uint8_t claim_seed[NL_ED25519_SEED_BYTES],
                           const uint64_t *seqs, size_t seq_count,
                           int64_t now_millis, const uint8_t nonce[16],
                           int32_t *out_deleted)
{
    static uint8_t signed_data[NL_SIGNED_MAX];
    static uint8_t body[NL_REQUEST_MAX];
    uint8_t reply[64];
    size_t reply_len = 0;
    size_t sat = 0;
    size_t bat = 0;
    size_t relay_id_len;
    size_t i;
    nl_status st;

    if (call == NULL || addr == NULL || tag == NULL || claim_seed == NULL ||
        nonce == NULL || out_deleted == NULL)
        return NL_ERR_INVALID;
    if (seq_count == 0) {
        *out_deleted = 0;
        return NL_OK;
    }
    if (seqs == NULL || seq_count > NL_MAX_DELETE_SEQS) return NL_ERR_INVALID;
    relay_id_len = strlen(addr->relay_id);

    sat += wire_text(signed_data + sat, "NEXUS/v3/relay-delete");
    sat += wire_field(signed_data + sat, tag, NL_TAG_BYTES);
    {
        uint8_t tmp[8];
        put_u64(tmp, (uint64_t)now_millis);
        sat += wire_field(signed_data + sat, tmp, 8);
    }
    sat += wire_field(signed_data + sat, nonce, 16);
    sat += wire_field(signed_data + sat, (const uint8_t *)addr->relay_id,
                      relay_id_len);
    for (i = 0; i < seq_count; i++) {
        uint8_t tmp[8];
        put_u64(tmp, seqs[i]);
        sat += wire_field(signed_data + sat, tmp, 8);
    }

    put_u64(body + bat, (uint64_t)now_millis);
    bat += 8;
    memcpy(body + bat, nonce, 16);
    bat += 16;
    body[bat++] = (uint8_t)relay_id_len;
    memcpy(body + bat, addr->relay_id, relay_id_len);
    bat += relay_id_len;
    body[bat++] = (uint8_t)(seq_count >> 8);
    body[bat++] = (uint8_t)seq_count;
    for (i = 0; i < seq_count; i++) {
        put_u64(body + bat, seqs[i]);
        bat += 8;
    }

    st = signed_call(call, ctx, addr, NL_OP_DELETE2, tag, claim_seed,
                     signed_data, sat, body, bat, reply, sizeof(reply),
                     &reply_len);
    nl_wipe(signed_data, sat);
    if (st != NL_OK) return st;
    if (reply_len < 5) return NL_ERR_INVALID;
    *out_deleted = (int32_t)get_u32(reply + 1);
    return NL_OK;
}
