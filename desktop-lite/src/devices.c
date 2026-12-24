/* SPDX-License-Identifier: CC0-1.0
 * Dispositivos vinculados byte a byte como Devices.kt. Todo parser
 * valida tamaños exactos antes de copiar nada a la estructura i
 * ninguna firma se da por buena sin verificarla.
 *
 * Buffers estaticos (sin malloc, sin hilos; no es reentrante, como
 * card.c): signed_bytes 16128 (lo firmado mas grande es la tarjeta
 * v3), devices_bytes 15920 (5 dispositivos serializados),
 * linked_bytes 4096, bundle_bytes 1776, address_bytes 1056,
 * cert_bytes 352, card_bytes 16384, inner_bytes 16640 (certificado
 * + tarjeta + nonce de la respuesta, con el margen k pide el
 * descifrado Kalyna), sealed_bytes 16640 (eso
 * cifrado con su tag) i response_bytes 18320 (la respuesta entera
 * o su texto ya decodificado). Total unos 105 KiB de BSS, k en el
 * Pentium III no es problema i no se toca todo a la vez. */
#include "nexus_lite/devices.h"
#include "nexus_lite/wire.h"

#include <string.h>

#define NL_MAX_FUTURE_MILLIS (5LL * 60 * 1000)
#define NL_CARD_MAX_LIFETIME_MILLIS (366LL * 24 * 3600 * 1000)
#define NL_CAP_MESSAGE 1

static uint8_t signed_bytes[16128];
static uint8_t devices_bytes[15920];
static uint8_t linked_bytes[4096];
static uint8_t bundle_bytes[1776];
static uint8_t address_bytes[NL_MAX_ADDRESSES * (NL_ADDRESS_MAX + 4)];
static uint8_t cert_bytes[352];
static uint8_t card_bytes[NL_ACCOUNT_CARD_BYTES_MAX];
static uint8_t inner_bytes[16640];
static uint8_t sealed_bytes[16640];
static uint8_t response_bytes[18320];

/* ---- utilidades de texto i fechas ----------------------------------- */

/* Recorta a max bytes sin partir un caracter UTF-8 por la mitad,
 * como el copy_alias de card.c. Kotlin recorta a 64 caracteres;
 * aki la estructura manda i son 64 bytes. */
static void copy_trunc(char *out, size_t max, const uint8_t *data,
                       size_t len)
{
    size_t n = len > max ? max : len;
    while (n > 0 && n < len && (data[n] & 0xc0) == 0x80) n--;
    memcpy(out, data, n);
    out[n] = '\0';
}

static int text_blank(const char *text)
{
    size_t i;
    for (i = 0; text[i] != '\0'; i++) {
        if (text[i] != ' ' && text[i] != '\t' && text[i] != '\n' &&
            text[i] != '\r')
            return 0;
    }
    return 1;
}

/* Nombre/plataforma/alias al emitir: recortado i, si ay fallback i
 * el texto esta en blanco, el fallback (el ifBlank de Kotlin). */
static void copy_clean(char *out, size_t max, const char *text,
                       const char *fallback)
{
    if (fallback != NULL && text_blank(text)) text = fallback;
    copy_trunc(out, max, (const uint8_t *)text, strlen(text));
}

/* Longitud de un campo de la estructura: tiene k aver un NUL
 * dentro de su hueco, si no la estructura esta mal reyenada. */
static int field_len(const char *text, size_t max, size_t *len)
{
    size_t n = 0;
    while (n <= max && text[n] != '\0') n++;
    if (n > max) return 0;
    *len = n;
    return 1;
}

/* expires > issued i la vida no pasa del maximo, sin desbordar
 * aunque las fechas vengan locas de fuera. */
static int lifetime_ok(int64_t issued_at, int64_t expires_at,
                       int64_t max_millis)
{
    uint64_t span;
    if (expires_at <= issued_at) return 0;
    span = (uint64_t)expires_at - (uint64_t)issued_at;
    return span <= (uint64_t)max_millis;
}

/* issued no esta mas de 5 minutos en el futuro respecto a now. */
static int not_too_future(int64_t issued_at, int64_t now)
{
    if (issued_at <= now) return 1;
    return (uint64_t)issued_at - (uint64_t)now <=
           (uint64_t)NL_MAX_FUTURE_MILLIS;
}

static void wire_int(nl_wire_writer *w, int32_t value)
{
    uint8_t bytes[4];
    uint32_t v = (uint32_t)value;
    bytes[0] = (uint8_t)(v >> 24);
    bytes[1] = (uint8_t)(v >> 16);
    bytes[2] = (uint8_t)(v >> 8);
    bytes[3] = (uint8_t)v;
    nl_wire_field(w, bytes, sizeof(bytes));
}

static int32_t wire_to_int(const uint8_t bytes[4])
{
    uint32_t v = ((uint32_t)bytes[0] << 24) |
                 ((uint32_t)bytes[1] << 16) |
                 ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
    return (int32_t)v;
}

/* ---- direcciones ----------------------------------------------------- */

static nl_status addresses_to_bytes(
    const char addresses[NL_MAX_ADDRESSES][NL_ADDRESS_MAX + 1],
    size_t address_count, uint8_t *out, size_t out_cap, size_t *out_len)
{
    nl_wire_writer w;
    size_t i;
    if (address_count > NL_MAX_ADDRESSES) return NL_ERR_INVALID;
    nl_wire_init(&w, out, out_cap);
    for (i = 0; i < address_count; i++) {
        size_t len = 0;
        if (!field_len(addresses[i], NL_ADDRESS_MAX, &len))
            return NL_ERR_INVALID;
        nl_wire_field(&w, (const uint8_t *)addresses[i], len);
    }
    return nl_wire_finish(&w, out_len);
}

static nl_status addresses_from_bytes(
    char addresses[NL_MAX_ADDRESSES][NL_ADDRESS_MAX + 1],
    size_t *address_count, const uint8_t *data, size_t len)
{
    nl_wire_field_view f[NL_MAX_ADDRESSES];
    size_t count = 0;
    size_t i;
    if (nl_wire_split(data, len, f, NL_MAX_ADDRESSES, NL_ADDRESS_MAX,
                      &count) != NL_OK)
        return NL_ERR_INVALID;
    *address_count = count;
    for (i = 0; i < count; i++) {
        memcpy(addresses[i], f[i].data, f[i].len);
        addresses[i][f[i].len] = '\0';
        if (!nl_address_valid(addresses[i])) return NL_ERR_INVALID;
    }
    return NL_OK;
}

/* Como el distinct().filter(valid).take(8) de Kotlin al crear. */
static void addresses_clean(
    char addresses[NL_MAX_ADDRESSES][NL_ADDRESS_MAX + 1],
    size_t *address_count, const char *const *input, size_t input_count)
{
    size_t i;
    size_t j;
    *address_count = 0;
    for (i = 0; i < input_count && *address_count < NL_MAX_ADDRESSES;
         i++) {
        int duplicate = 0;
        if (!nl_address_valid(input[i])) continue;
        for (j = 0; j < *address_count; j++) {
            if (strcmp(addresses[j], input[i]) == 0) duplicate = 1;
        }
        if (duplicate) continue;
        memcpy(addresses[*address_count], input[i],
               strlen(input[i]) + 1);
        (*address_count)++;
    }
}

/* ---- texto: Base64url sin reyeno i Base45 (RFC 9285) -----------------
 * Duplicado minimo de lo estatico de card.c, k no se toca. La
 * decodificacion Base64url salta el blanco (como el filterNot de
 * Kotlin) i la Base45 no, porke el espacio es un caracter con
 * significado; en Base45 solo se recortan saltos de linea del
 * final, k un espacio final es dato. */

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

static nl_status base64url_decode(const char *text, size_t len,
                                  uint8_t *out, size_t out_cap,
                                  size_t *out_len)
{
    size_t i;
    size_t at = 0;
    int group[4];
    size_t group_len = 0;
    for (i = 0; i < len; i++) {
        char c = text[i];
        int v;
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') continue;
        v = base64_value(c);
        if (v < 0) return NL_ERR_INVALID;
        group[group_len++] = v;
        if (group_len == 4) {
            uint32_t n = ((uint32_t)group[0] << 18) |
                         ((uint32_t)group[1] << 12) |
                         ((uint32_t)group[2] << 6) | (uint32_t)group[3];
            if (at + 3 > out_cap) return NL_ERR_INVALID;
            out[at++] = (uint8_t)(n >> 16);
            out[at++] = (uint8_t)(n >> 8);
            out[at++] = (uint8_t)n;
            group_len = 0;
        }
    }
    if (group_len == 1) return NL_ERR_INVALID;
    if (group_len == 2) {
        if (at + 1 > out_cap) return NL_ERR_INVALID;
        out[at++] = (uint8_t)(((uint32_t)group[0] << 2) |
                              ((uint32_t)group[1] >> 4));
    } else if (group_len == 3) {
        uint32_t n = ((uint32_t)group[0] << 18) |
                     ((uint32_t)group[1] << 12) |
                     ((uint32_t)group[2] << 6);
        if (at + 2 > out_cap) return NL_ERR_INVALID;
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

static nl_status base45_decode(const char *text, size_t len,
                               uint8_t *out, size_t out_cap,
                               size_t *out_len)
{
    size_t i = 0;
    size_t at = 0;
    while (len > 0 && (text[len - 1] == '\n' || text[len - 1] == '\r' ||
                       text[len - 1] == '\t'))
        len--;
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

static const char *skip_blank(const char *text)
{
    while (*text == ' ' || *text == '\t' || *text == '\n' ||
           *text == '\r')
        text++;
    return text;
}

static int has_prefix(const char *text, const char *prefix)
{
    if (text == NULL) return 0;
    text = skip_blank(text);
    return strncmp(text, prefix, strlen(prefix)) == 0;
}

static nl_status text_encode(const char *prefix, int qr,
                             const uint8_t *bytes, size_t len,
                             char *out, size_t out_cap)
{
    size_t prefix_len = strlen(prefix);
    if (out == NULL || prefix_len + 1 > out_cap) return NL_ERR_INVALID;
    memcpy(out, prefix, prefix_len);
    if (qr)
        return base45_encode(bytes, len, out + prefix_len,
                             out_cap - prefix_len);
    return base64url_encode(bytes, len, out + prefix_len,
                            out_cap - prefix_len);
}

/* Decodifica un texto con su prefijo normal o su prefijo QR. */
static nl_status text_decode(const char *text, const char *prefix,
                             const char *qr_prefix, uint8_t *out,
                             size_t out_cap, size_t *out_len)
{
    size_t prefix_len;
    if (text == NULL) return NL_ERR_INVALID;
    text = skip_blank(text);
    prefix_len = strlen(qr_prefix);
    if (strncmp(text, qr_prefix, prefix_len) == 0) {
        return base45_decode(text + prefix_len,
                             strlen(text + prefix_len), out, out_cap,
                             out_len);
    }
    prefix_len = strlen(prefix);
    if (strncmp(text, prefix, prefix_len) != 0) return NL_ERR_INVALID;
    return base64url_decode(text + prefix_len,
                            strlen(text + prefix_len), out, out_cap,
                            out_len);
}

/* ---- certificado de dispositivo -------------------------------------- */

static void sha512_wire_field(nl_sha512_ctx *ctx, const uint8_t *data,
                              size_t len)
{
    uint8_t prefix[4];
    prefix[0] = (uint8_t)(len >> 24);
    prefix[1] = (uint8_t)(len >> 16);
    prefix[2] = (uint8_t)(len >> 8);
    prefix[3] = (uint8_t)len;
    nl_sha512_update(ctx, prefix, sizeof(prefix));
    if (len > 0) nl_sha512_update(ctx, data, len);
}

void nl_device_bundle_hash(const nl_bundle *bundle, uint8_t out[32])
{
    nl_sha512_ctx ctx;
    uint8_t digest[NL_SHA512_BYTES];
    size_t bundle_len = 0;
    if (out == NULL) return;
    if (bundle == NULL) {
        memset(out, 0, 32);
        return;
    }
    if (nl_bundle_serialize(bundle, bundle_bytes, sizeof(bundle_bytes),
                            &bundle_len) != NL_OK) {
        memset(out, 0, 32);
        return;
    }
    nl_sha512_init(&ctx);
    sha512_wire_field(&ctx, (const uint8_t *)"NEXUS/v3/device-bundle",
                      strlen("NEXUS/v3/device-bundle"));
    sha512_wire_field(&ctx, bundle_bytes, bundle_len);
    nl_sha512_final(&ctx, digest);
    memcpy(out, digest, 32);
}

static nl_status cert_signed_bytes(const nl_device_cert *cert,
                                   uint8_t *out, size_t out_cap,
                                   size_t *out_len)
{
    nl_wire_writer w;
    size_t name_len = 0;
    size_t platform_len = 0;
    if (!field_len(cert->name, NL_DEVICE_NAME_MAX, &name_len) ||
        !field_len(cert->platform, NL_DEVICE_PLATFORM_MAX,
                   &platform_len))
        return NL_ERR_INVALID;
    nl_wire_init(&w, out, out_cap);
    nl_wire_text(&w, "NEXUS/v3/device");
    nl_wire_field(&w, cert->account_key, 32);
    nl_wire_field(&w, cert->device_key, 32);
    nl_wire_field(&w, cert->device_id, 16);
    nl_wire_field(&w, (const uint8_t *)cert->name, name_len);
    nl_wire_field(&w, (const uint8_t *)cert->platform, platform_len);
    nl_wire_field(&w, cert->bundle_hash, 32);
    nl_wire_long(&w, cert->issued_at);
    nl_wire_long(&w, cert->expires_at);
    wire_int(&w, cert->capabilities);
    nl_wire_long(&w, cert->revocation_epoch);
    return nl_wire_finish(&w, out_len);
}

int nl_device_cert_valid_at(const nl_device_cert *cert, int64_t now)
{
    size_t len = 0;
    if (cert == NULL) return 0;
    if (cert->expires_at <= now) return 0;
    if (!not_too_future(cert->issued_at, now)) return 0;
    if (cert_signed_bytes(cert, signed_bytes, sizeof(signed_bytes),
                          &len) != NL_OK)
        return 0;
    return nl_identity_verify(cert->account_key, signed_bytes, len,
                              cert->signature);
}

nl_status nl_device_cert_issue(nl_device_cert *cert,
                               const nl_identity *primary,
                               const uint8_t device_key[32],
                               const uint8_t device_id[16],
                               const char *name, const char *platform,
                               const nl_bundle *bundle, int64_t now,
                               int64_t revocation_epoch)
{
    size_t len = 0;
    uint8_t key_copy[32];
    uint8_t id_copy[16];
    uint8_t hash[32];
    char name_copy[NL_DEVICE_NAME_MAX + 1];
    char platform_copy[NL_DEVICE_PLATFORM_MAX + 1];
    if (cert == NULL || primary == NULL || device_key == NULL ||
        device_id == NULL || name == NULL || platform == NULL ||
        bundle == NULL || revocation_epoch < 0)
        return NL_ERR_INVALID;
    /* Copias antes de tocar cert: renovar sobre el mismo
     * certificado pasando sus propios campos tiene k funcionar. */
    memcpy(key_copy, device_key, 32);
    memcpy(id_copy, device_id, 16);
    copy_clean(name_copy, NL_DEVICE_NAME_MAX, name, "Dispositivo");
    copy_clean(platform_copy, NL_DEVICE_PLATFORM_MAX, platform, NULL);
    nl_device_bundle_hash(bundle, hash);
    memset(cert, 0, sizeof(*cert));
    memcpy(cert->account_key, primary->public_key, 32);
    memcpy(cert->device_key, key_copy, 32);
    memcpy(cert->device_id, id_copy, 16);
    strcpy(cert->name, name_copy);
    strcpy(cert->platform, platform_copy);
    memcpy(cert->bundle_hash, hash, 32);
    cert->issued_at = now;
    cert->expires_at = now + NL_CERT_LIFETIME_MILLIS;
    cert->capabilities = NL_CAP_MESSAGE;
    cert->revocation_epoch = revocation_epoch;
    if (cert_signed_bytes(cert, signed_bytes, sizeof(signed_bytes),
                          &len) != NL_OK)
        return NL_ERR_INVALID;
    return nl_identity_sign(primary, signed_bytes, len, cert->signature);
}

nl_status nl_device_cert_serialize(const nl_device_cert *cert,
                                   uint8_t *out, size_t cap,
                                   size_t *len)
{
    nl_wire_writer w;
    size_t name_len = 0;
    size_t platform_len = 0;
    if (cert == NULL ||
        !field_len(cert->name, NL_DEVICE_NAME_MAX, &name_len) ||
        !field_len(cert->platform, NL_DEVICE_PLATFORM_MAX,
                   &platform_len))
        return NL_ERR_INVALID;
    nl_wire_init(&w, out, cap);
    nl_wire_field(&w, cert->account_key, 32);
    nl_wire_field(&w, cert->device_key, 32);
    nl_wire_field(&w, cert->device_id, 16);
    nl_wire_field(&w, (const uint8_t *)cert->name, name_len);
    nl_wire_field(&w, (const uint8_t *)cert->platform, platform_len);
    nl_wire_field(&w, cert->bundle_hash, 32);
    nl_wire_long(&w, cert->issued_at);
    nl_wire_long(&w, cert->expires_at);
    wire_int(&w, cert->capabilities);
    nl_wire_long(&w, cert->revocation_epoch);
    nl_wire_field(&w, cert->signature, 64);
    return nl_wire_finish(&w, len);
}

nl_status nl_device_cert_parse(nl_device_cert *cert,
                               const uint8_t *data, size_t len)
{
    nl_wire_field_view f[11];
    size_t count = 0;
    size_t signed_len = 0;
    if (cert == NULL ||
        nl_wire_split(data, len, f, 11, 256, &count) != NL_OK ||
        count != 11 || f[0].len != 32 || f[1].len != 32 ||
        f[2].len != 16 || f[5].len != 32 || f[6].len != 8 ||
        f[7].len != 8 || f[8].len != 4 || f[9].len != 8 ||
        f[10].len != 64)
        return NL_ERR_INVALID;
    memset(cert, 0, sizeof(*cert));
    memcpy(cert->account_key, f[0].data, 32);
    memcpy(cert->device_key, f[1].data, 32);
    memcpy(cert->device_id, f[2].data, 16);
    copy_trunc(cert->name, NL_DEVICE_NAME_MAX, f[3].data, f[3].len);
    copy_trunc(cert->platform, NL_DEVICE_PLATFORM_MAX, f[4].data,
               f[4].len);
    memcpy(cert->bundle_hash, f[5].data, 32);
    cert->issued_at = nl_wire_to_long(f[6].data);
    cert->expires_at = nl_wire_to_long(f[7].data);
    cert->capabilities = wire_to_int(f[8].data);
    cert->revocation_epoch = nl_wire_to_long(f[9].data);
    memcpy(cert->signature, f[10].data, 64);
    if (!lifetime_ok(cert->issued_at, cert->expires_at,
                     NL_CERT_LIFETIME_MILLIS) ||
        cert->revocation_epoch < 0)
        return NL_ERR_INVALID;
    if (cert_signed_bytes(cert, signed_bytes, sizeof(signed_bytes),
                          &signed_len) != NL_OK ||
        !nl_identity_verify(cert->account_key, signed_bytes, signed_len,
                            cert->signature))
        return NL_ERR_AUTH;
    return NL_OK;
}

/* ---- dispositivo vinculado ------------------------------------------- */

nl_status nl_linked_device_serialize(const nl_linked_device *device,
                                     uint8_t *out, size_t cap,
                                     size_t *len)
{
    nl_wire_writer w;
    size_t cert_len = 0;
    size_t bundle_len = 0;
    size_t addresses_len = 0;
    if (device == NULL) return NL_ERR_INVALID;
    if (device->has_cert &&
        nl_device_cert_serialize(&device->cert, cert_bytes,
                                 sizeof(cert_bytes),
                                 &cert_len) != NL_OK)
        return NL_ERR_INVALID;
    if (nl_bundle_serialize(&device->bundle, bundle_bytes,
                            sizeof(bundle_bytes),
                            &bundle_len) != NL_OK ||
        addresses_to_bytes(device->addresses, device->address_count,
                           address_bytes, sizeof(address_bytes),
                           &addresses_len) != NL_OK)
        return NL_ERR_INVALID;
    nl_wire_init(&w, out, cap);
    nl_wire_field(&w, cert_bytes, cert_len); /* vacio si no ay cert */
    nl_wire_field(&w, bundle_bytes, bundle_len);
    nl_wire_field(&w, address_bytes, addresses_len);
    return nl_wire_finish(&w, len);
}

nl_status nl_linked_device_parse(nl_linked_device *device,
                                 const uint8_t *data, size_t len)
{
    nl_wire_field_view f[3];
    size_t count = 0;
    uint8_t hash[32];
    if (device == NULL ||
        nl_wire_split(data, len, f, 3, 8192, &count) != NL_OK ||
        count != 3)
        return NL_ERR_INVALID;
    memset(device, 0, sizeof(*device));
    if (nl_bundle_parse(&device->bundle, f[1].data, f[1].len) != NL_OK ||
        addresses_from_bytes(device->addresses, &device->address_count,
                             f[2].data, f[2].len) != NL_OK)
        return NL_ERR_INVALID;
    if (!nl_bundle_authentic(&device->bundle)) return NL_ERR_AUTH;
    if (f[0].len == 0) {
        device->has_cert = 0;
        return NL_OK;
    }
    {
        nl_status status =
            nl_device_cert_parse(&device->cert, f[0].data, f[0].len);
        if (status != NL_OK) return status;
    }
    device->has_cert = 1;
    nl_device_bundle_hash(&device->bundle, hash);
    if (memcmp(device->cert.device_key,
               device->bundle.identity_key, 32) != 0 ||
        memcmp(device->cert.bundle_hash, hash, 32) != 0)
        return NL_ERR_AUTH;
    return NL_OK;
}

/* ---- tarjeta de cuenta v3 -------------------------------------------- */

const nl_linked_device *nl_account_card_primary(const nl_account_card *card)
{
    if (card == NULL) return NULL;
    return nl_account_card_find(card, card->account_key);
}

const nl_linked_device *nl_account_card_find(const nl_account_card *card,
                                             const uint8_t device_key[32])
{
    size_t i;
    if (card == NULL || device_key == NULL) return NULL;
    for (i = 0; i < card->device_count && i < NL_MAX_DEVICES; i++) {
        if (memcmp(card->devices[i].bundle.identity_key, device_key,
                   32) == 0)
            return &card->devices[i];
    }
    return NULL;
}

/* Los dispositivos serializados uno detras de otro, cada uno como
 * un campo Wire, k es como van dentro de la tarjeta i de su firma. */
static nl_status devices_to_bytes(const nl_linked_device *devices,
                                  size_t device_count, size_t *out_len)
{
    nl_wire_writer w;
    size_t i;
    if (device_count > NL_MAX_DEVICES) return NL_ERR_INVALID;
    nl_wire_init(&w, devices_bytes, sizeof(devices_bytes));
    for (i = 0; i < device_count; i++) {
        size_t len = 0;
        if (nl_linked_device_serialize(&devices[i], linked_bytes,
                                       sizeof(linked_bytes),
                                       &len) != NL_OK)
            return NL_ERR_INVALID;
        nl_wire_field(&w, linked_bytes, len);
    }
    return nl_wire_finish(&w, out_len);
}

static nl_status account_signed_bytes(const nl_account_card *card,
                                      uint8_t *out, size_t out_cap,
                                      size_t *out_len)
{
    nl_wire_writer w;
    size_t alias_len = 0;
    size_t devices_len = 0;
    if (!field_len(card->alias, NL_ALIAS_MAX, &alias_len) ||
        devices_to_bytes(card->devices, card->device_count,
                         &devices_len) != NL_OK)
        return NL_ERR_INVALID;
    nl_wire_init(&w, out, out_cap);
    nl_wire_text(&w, "NEXUS/v3/card");
    nl_wire_byte(&w, 3);
    nl_wire_field(&w, (const uint8_t *)card->alias, alias_len);
    nl_wire_field(&w, card->account_key, 32);
    nl_wire_long(&w, card->issued_at);
    nl_wire_long(&w, card->expires_at);
    nl_wire_long(&w, card->generation);
    nl_wire_long(&w, card->revocation_epoch);
    nl_wire_field(&w, devices_bytes, devices_len);
    return nl_wire_finish(&w, out_len);
}

nl_status nl_account_card_issue(nl_account_card *card,
                                const nl_identity *primary,
                                const char *alias,
                                const nl_linked_device *devices,
                                size_t device_count, int64_t issued_at,
                                int64_t expires_at, int64_t generation,
                                int64_t revocation_epoch)
{
    size_t len = 0;
    size_t i;
    char alias_copy[NL_ALIAS_MAX + 1];
    if (card == NULL || primary == NULL || alias == NULL ||
        devices == NULL || device_count < 1 ||
        device_count > NL_MAX_DEVICES || generation < 1 ||
        revocation_epoch < 0 ||
        !lifetime_ok(issued_at, expires_at,
                     NL_CARD_MAX_LIFETIME_MILLIS))
        return NL_ERR_INVALID;
    /* Alias copiado i dispositivos movidos antes de pisar nada:
     * reemitir la tarjeta sobre si misma tiene k funcionar. */
    copy_clean(alias_copy, NL_ALIAS_MAX, alias, NULL);
    memmove(card->devices, devices,
            device_count * sizeof(nl_linked_device));
    for (i = device_count; i < NL_MAX_DEVICES; i++)
        memset(&card->devices[i], 0, sizeof(nl_linked_device));
    strcpy(card->alias, alias_copy);
    memcpy(card->account_key, primary->public_key, 32);
    card->issued_at = issued_at;
    card->expires_at = expires_at;
    card->generation = generation;
    card->revocation_epoch = revocation_epoch;
    card->device_count = device_count;
    if (account_signed_bytes(card, signed_bytes, sizeof(signed_bytes),
                             &len) != NL_OK)
        return NL_ERR_INVALID;
    return nl_identity_sign(primary, signed_bytes, len, card->signature);
}

nl_status nl_account_card_serialize(const nl_account_card *card,
                                    uint8_t *out, size_t cap,
                                    size_t *len)
{
    nl_wire_writer w;
    size_t alias_len = 0;
    size_t devices_len = 0;
    if (card == NULL ||
        !field_len(card->alias, NL_ALIAS_MAX, &alias_len) ||
        devices_to_bytes(card->devices, card->device_count,
                         &devices_len) != NL_OK)
        return NL_ERR_INVALID;
    nl_wire_init(&w, out, cap);
    nl_wire_byte(&w, 3);
    nl_wire_field(&w, (const uint8_t *)card->alias, alias_len);
    nl_wire_field(&w, card->account_key, 32);
    nl_wire_long(&w, card->issued_at);
    nl_wire_long(&w, card->expires_at);
    nl_wire_long(&w, card->generation);
    nl_wire_long(&w, card->revocation_epoch);
    nl_wire_field(&w, devices_bytes, devices_len);
    nl_wire_field(&w, card->signature, 64);
    return nl_wire_finish(&w, len);
}

nl_status nl_account_card_parse(nl_account_card *card,
                                const uint8_t *data, size_t len,
                                int64_t now, int check_validity)
{
    nl_wire_field_view f[9];
    nl_wire_field_view device_fields[NL_MAX_DEVICES];
    size_t count = 0;
    size_t device_count = 0;
    size_t signed_len = 0;
    size_t i;
    size_t j;
    size_t primaries = 0;
    if (card == NULL ||
        nl_wire_split(data, len, f, 9, 64 * 1024, &count) != NL_OK ||
        count != 9 || f[0].len != 1 || f[0].data[0] != 3 ||
        f[2].len != 32 || f[3].len != 8 || f[4].len != 8 ||
        f[5].len != 8 || f[6].len != 8 || f[8].len != 64)
        return NL_ERR_INVALID;
    if (nl_wire_split(f[7].data, f[7].len, device_fields,
                      NL_MAX_DEVICES, 8192, &device_count) != NL_OK)
        return NL_ERR_INVALID;
    memset(card, 0, sizeof(*card));
    copy_trunc(card->alias, NL_ALIAS_MAX, f[1].data, f[1].len);
    memcpy(card->account_key, f[2].data, 32);
    card->issued_at = nl_wire_to_long(f[3].data);
    card->expires_at = nl_wire_to_long(f[4].data);
    card->generation = nl_wire_to_long(f[5].data);
    card->revocation_epoch = nl_wire_to_long(f[6].data);
    memcpy(card->signature, f[8].data, 64);
    card->device_count = device_count;
    for (i = 0; i < device_count; i++) {
        nl_status status = nl_linked_device_parse(
            &card->devices[i], device_fields[i].data,
            device_fields[i].len);
        if (status != NL_OK) return status;
    }
    if (card->generation < 1 || card->revocation_epoch < 0 ||
        !lifetime_ok(card->issued_at, card->expires_at,
                     NL_CARD_MAX_LIFETIME_MILLIS) ||
        device_count < 1 || device_count > NL_MAX_DEVICES)
        return NL_ERR_INVALID;
    for (i = 0; i < device_count; i++) {
        const nl_linked_device *device = &card->devices[i];
        if (memcmp(device->bundle.identity_key, card->account_key,
                   32) == 0)
            primaries++;
        for (j = i + 1; j < device_count; j++) {
            if (memcmp(device->bundle.identity_key,
                       card->devices[j].bundle.identity_key,
                       32) == 0)
                return NL_ERR_INVALID; /* clave repetida */
        }
        /* Sin certificado, de otra cuenta, de otra epoca o (si se
         * pide vigencia) caducado: la tarjeta entera fuera. */
        if (!device->has_cert ||
            memcmp(device->cert.account_key, card->account_key,
                   32) != 0 ||
            device->cert.revocation_epoch != card->revocation_epoch ||
            (check_validity &&
             !nl_device_cert_valid_at(&device->cert, now)))
            return NL_ERR_INVALID;
    }
    if (primaries != 1) return NL_ERR_INVALID;
    if (account_signed_bytes(card, signed_bytes, sizeof(signed_bytes),
                             &signed_len) != NL_OK ||
        !nl_identity_verify(card->account_key, signed_bytes, signed_len,
                            card->signature))
        return NL_ERR_AUTH;
    return NL_OK;
}

nl_status nl_account_card_to_text(const nl_account_card *card, int qr,
                                  char *out, size_t cap)
{
    size_t len = 0;
    if (card == NULL || out == NULL) return NL_ERR_INVALID;
    if (nl_account_card_serialize(card, card_bytes, sizeof(card_bytes),
                                  &len) != NL_OK)
        return NL_ERR_INVALID;
    return text_encode(qr ? "NEXUS3:" : "nexus3:", qr, card_bytes, len,
                       out, cap);
}

nl_status nl_account_card_from_text(nl_account_card *card,
                                    const char *text, int64_t now)
{
    size_t len = 0;
    if (card == NULL ||
        text_decode(text, "nexus3:", "NEXUS3:", card_bytes,
                    sizeof(card_bytes), &len) != NL_OK)
        return NL_ERR_INVALID;
    return nl_account_card_parse(card, card_bytes, len, now, 1);
}

int nl_account_card_is_text(const char *text)
{
    return has_prefix(text, "nexus3:") || has_prefix(text, "NEXUS3:");
}

/* ---- solicitud de emparejamiento ------------------------------------- */

static nl_status pairing_signed_bytes(const nl_pairing_request *request,
                                      uint8_t *out, size_t out_cap,
                                      size_t *out_len)
{
    nl_wire_writer w;
    size_t name_len = 0;
    size_t platform_len = 0;
    size_t bundle_len = 0;
    size_t addresses_len = 0;
    if (!field_len(request->name, NL_DEVICE_NAME_MAX, &name_len) ||
        !field_len(request->platform, NL_DEVICE_PLATFORM_MAX,
                   &platform_len) ||
        nl_bundle_serialize(&request->bundle, bundle_bytes,
                            sizeof(bundle_bytes),
                            &bundle_len) != NL_OK ||
        addresses_to_bytes(request->addresses, request->address_count,
                           address_bytes, sizeof(address_bytes),
                           &addresses_len) != NL_OK)
        return NL_ERR_INVALID;
    nl_wire_init(&w, out, out_cap);
    nl_wire_text(&w, "NEXUS/v3/pair-request");
    nl_wire_field(&w, (const uint8_t *)request->name, name_len);
    nl_wire_field(&w, (const uint8_t *)request->platform, platform_len);
    nl_wire_field(&w, bundle_bytes, bundle_len);
    nl_wire_field(&w, address_bytes, addresses_len);
    nl_wire_field(&w, request->nonce, 16);
    nl_wire_long(&w, request->issued_at);
    nl_wire_long(&w, request->expires_at);
    return nl_wire_finish(&w, out_len);
}

nl_status nl_pairing_request_create(nl_pairing_request *request,
                                    const nl_identity *device,
                                    const char *name,
                                    const char *platform,
                                    const nl_bundle *bundle,
                                    const char *const *addresses,
                                    size_t address_count, int64_t now,
                                    const uint8_t nonce[16])
{
    size_t len = 0;
    char name_copy[NL_DEVICE_NAME_MAX + 1];
    char platform_copy[NL_DEVICE_PLATFORM_MAX + 1];
    char clean_addresses[NL_MAX_ADDRESSES][NL_ADDRESS_MAX + 1];
    size_t clean_count = 0;
    uint8_t nonce_copy[16];
    nl_bundle bundle_copy;
    if (request == NULL || device == NULL || name == NULL ||
        platform == NULL || bundle == NULL || nonce == NULL ||
        (addresses == NULL && address_count > 0))
        return NL_ERR_INVALID;
    copy_clean(name_copy, NL_DEVICE_NAME_MAX, name, "Ordenador");
    copy_clean(platform_copy, NL_DEVICE_PLATFORM_MAX, platform, NULL);
    bundle_copy = *bundle;
    addresses_clean(clean_addresses, &clean_count, addresses,
                    address_count);
    memcpy(nonce_copy, nonce, 16);
    memset(request, 0, sizeof(*request));
    strcpy(request->name, name_copy);
    strcpy(request->platform, platform_copy);
    request->bundle = bundle_copy;
    memcpy(request->addresses, clean_addresses,
           sizeof(clean_addresses));
    request->address_count = clean_count;
    memcpy(request->nonce, nonce_copy, 16);
    request->issued_at = now;
    request->expires_at = now + NL_PAIRING_LIFETIME_MILLIS;
    if (pairing_signed_bytes(request, signed_bytes,
                             sizeof(signed_bytes), &len) != NL_OK)
        return NL_ERR_INVALID;
    return nl_identity_sign(device, signed_bytes, len,
                            request->signature);
}

nl_status nl_pairing_request_serialize(const nl_pairing_request *request,
                                       uint8_t *out, size_t cap,
                                       size_t *len)
{
    nl_wire_writer w;
    size_t name_len = 0;
    size_t platform_len = 0;
    size_t bundle_len = 0;
    size_t addresses_len = 0;
    if (request == NULL ||
        !field_len(request->name, NL_DEVICE_NAME_MAX, &name_len) ||
        !field_len(request->platform, NL_DEVICE_PLATFORM_MAX,
                   &platform_len) ||
        nl_bundle_serialize(&request->bundle, bundle_bytes,
                            sizeof(bundle_bytes),
                            &bundle_len) != NL_OK ||
        addresses_to_bytes(request->addresses, request->address_count,
                           address_bytes, sizeof(address_bytes),
                           &addresses_len) != NL_OK)
        return NL_ERR_INVALID;
    nl_wire_init(&w, out, cap);
    nl_wire_field(&w, (const uint8_t *)request->name, name_len);
    nl_wire_field(&w, (const uint8_t *)request->platform, platform_len);
    nl_wire_field(&w, bundle_bytes, bundle_len);
    nl_wire_field(&w, address_bytes, addresses_len);
    nl_wire_field(&w, request->nonce, 16);
    nl_wire_long(&w, request->issued_at);
    nl_wire_long(&w, request->expires_at);
    nl_wire_field(&w, request->signature, 64);
    return nl_wire_finish(&w, len);
}

nl_status nl_pairing_request_parse(nl_pairing_request *request,
                                   const uint8_t *data, size_t len,
                                   int64_t now)
{
    nl_wire_field_view f[8];
    size_t count = 0;
    size_t signed_len = 0;
    if (request == NULL ||
        nl_wire_split(data, len, f, 8, 8192, &count) != NL_OK ||
        count != 8 || f[4].len != 16 || f[5].len != 8 ||
        f[6].len != 8 || f[7].len != 64)
        return NL_ERR_INVALID;
    memset(request, 0, sizeof(*request));
    copy_trunc(request->name, NL_DEVICE_NAME_MAX, f[0].data, f[0].len);
    copy_trunc(request->platform, NL_DEVICE_PLATFORM_MAX, f[1].data,
               f[1].len);
    if (nl_bundle_parse(&request->bundle, f[2].data, f[2].len) !=
            NL_OK ||
        addresses_from_bytes(request->addresses,
                             &request->address_count, f[3].data,
                             f[3].len) != NL_OK)
        return NL_ERR_INVALID;
    memcpy(request->nonce, f[4].data, 16);
    request->issued_at = nl_wire_to_long(f[5].data);
    request->expires_at = nl_wire_to_long(f[6].data);
    memcpy(request->signature, f[7].data, 64);
    if (!lifetime_ok(request->issued_at, request->expires_at,
                     NL_PAIRING_LIFETIME_MILLIS) ||
        request->expires_at <= now ||
        !not_too_future(request->issued_at, now) ||
        !nl_bundle_usable_at(&request->bundle, now))
        return NL_ERR_INVALID;
    if (!nl_bundle_authentic(&request->bundle)) return NL_ERR_AUTH;
    if (pairing_signed_bytes(request, signed_bytes,
                             sizeof(signed_bytes),
                             &signed_len) != NL_OK ||
        !nl_identity_verify(request->bundle.identity_key, signed_bytes,
                            signed_len, request->signature))
        return NL_ERR_AUTH;
    return NL_OK;
}

nl_status nl_pairing_request_to_text(const nl_pairing_request *request,
                                     int qr, char *out, size_t cap)
{
    size_t len = 0;
    if (request == NULL || out == NULL) return NL_ERR_INVALID;
    if (nl_pairing_request_serialize(request, linked_bytes,
                                     sizeof(linked_bytes),
                                     &len) != NL_OK)
        return NL_ERR_INVALID;
    return text_encode(qr ? "NEXUSLINK1:" : "nexuslink1:", qr,
                       linked_bytes, len, out, cap);
}

nl_status nl_pairing_request_from_text(nl_pairing_request *request,
                                       const char *text, int64_t now)
{
    size_t len = 0;
    if (request == NULL ||
        text_decode(text, "nexuslink1:", "NEXUSLINK1:", linked_bytes,
                    sizeof(linked_bytes), &len) != NL_OK)
        return NL_ERR_INVALID;
    return nl_pairing_request_parse(request, linked_bytes, len, now);
}

int nl_pairing_is_request_text(const char *text)
{
    return has_prefix(text, "nexuslink1:") ||
           has_prefix(text, "NEXUSLINK1:");
}

int nl_pairing_is_response_text(const char *text)
{
    return has_prefix(text, "nexuslink2:") ||
           has_prefix(text, "NEXUSLINK2:");
}

/* ---- respuesta sellada ----------------------------------------------- */

/* AAD: SHA-512 del Wire con dominio, nonce, efimera i ct ML-KEM. */
static void pairing_aad(const uint8_t nonce[16],
                        const uint8_t ephemeral[32],
                        const uint8_t *kem_ciphertext,
                        size_t kem_ciphertext_len,
                        uint8_t out[NL_SHA512_BYTES])
{
    nl_sha512_ctx ctx;
    nl_sha512_init(&ctx);
    sha512_wire_field(&ctx, (const uint8_t *)"NEXUS/v3/pair-response",
                      strlen("NEXUS/v3/pair-response"));
    sha512_wire_field(&ctx, nonce, 16);
    sha512_wire_field(&ctx, ephemeral, 32);
    sha512_wire_field(&ctx, kem_ciphertext, kem_ciphertext_len);
    nl_sha512_final(&ctx, out);
}

/* Clave Kalyna: HKDF(ML-KEM || DH, salt = nonce, info dominio). */
static nl_status pairing_key(const uint8_t kem_secret[32],
                             const uint8_t dh[32],
                             const uint8_t nonce[16],
                             uint8_t key[NL_KALYNA_KEY_BYTES])
{
    uint8_t ikm[64];
    nl_status status;
    memcpy(ikm, kem_secret, 32);
    memcpy(ikm + 32, dh, 32);
    status = nl_hkdf_sha512(key, NL_KALYNA_KEY_BYTES, ikm, sizeof(ikm),
                            nonce, 16,
                            (const uint8_t *)"NEXUS/v3/pair-response-key",
                            strlen("NEXUS/v3/pair-response-key"));
    nl_wipe(ikm, sizeof(ikm));
    return status;
}

nl_status nl_pairing_response_seal(const nl_pairing_request *request,
                                   const nl_device_cert *cert,
                                   const nl_account_card *card,
                                   const uint8_t coins[128], int qr,
                                   char *out, size_t cap)
{
    uint8_t ephemeral_public[32];
    uint8_t kem_ciphertext[NL_MLKEM1024_CIPHERTEXT_BYTES];
    uint8_t kem_secret[NL_MLKEM1024_SHARED_SECRET_BYTES];
    uint8_t dh[32];
    uint8_t key[NL_KALYNA_KEY_BYTES];
    uint8_t aad[NL_SHA512_BYTES];
    size_t cert_len = 0;
    size_t card_len = 0;
    size_t inner_len = 0;
    size_t sealed_len = 0;
    size_t response_len = 0;
    nl_wire_writer w;
    nl_status status;
    if (request == NULL || cert == NULL || card == NULL ||
        coins == NULL || out == NULL)
        return NL_ERR_INVALID;
    if (nl_device_cert_serialize(cert, cert_bytes, sizeof(cert_bytes),
                                 &cert_len) != NL_OK ||
        nl_account_card_serialize(card, card_bytes, sizeof(card_bytes),
                                  &card_len) != NL_OK)
        return NL_ERR_INVALID;
    nl_wire_init(&w, inner_bytes, sizeof(inner_bytes));
    nl_wire_field(&w, cert_bytes, cert_len);
    nl_wire_field(&w, card_bytes, card_len);
    nl_wire_field(&w, request->nonce, 16);
    if (nl_wire_finish(&w, &inner_len) != NL_OK) return NL_ERR_INVALID;
    /* coins: escalar X25519(32) || coins ML-KEM(32) || nonce(64). */
    status = nl_x25519_base(ephemeral_public, coins);
    if (status == NL_OK)
        status = nl_mlkem1024_encaps_with_coins(
            kem_ciphertext, kem_secret, request->bundle.kem_public,
            coins + 32);
    if (status == NL_OK)
        status = nl_x25519(dh, coins, request->bundle.x25519_public);
    if (status != NL_OK) {
        nl_wipe(kem_secret, sizeof(kem_secret));
        nl_wipe(dh, sizeof(dh));
        return status;
    }
    pairing_aad(request->nonce, ephemeral_public, kem_ciphertext,
                sizeof(kem_ciphertext), aad);
    status = pairing_key(kem_secret, dh, request->nonce, key);
    nl_wipe(kem_secret, sizeof(kem_secret));
    nl_wipe(dh, sizeof(dh));
    if (status != NL_OK) return status;
    status = nl_kalyna512_kgcm_encrypt(
        sealed_bytes, sizeof(sealed_bytes), &sealed_len, key,
        coins + 64, aad, sizeof(aad), inner_bytes, inner_len);
    nl_wipe(key, sizeof(key));
    if (status != NL_OK) return status;
    nl_wire_init(&w, response_bytes, sizeof(response_bytes));
    nl_wire_field(&w, ephemeral_public, 32);
    nl_wire_field(&w, kem_ciphertext, sizeof(kem_ciphertext));
    nl_wire_field(&w, coins + 64, NL_KALYNA_NONCE_BYTES);
    nl_wire_field(&w, sealed_bytes, sealed_len);
    if (nl_wire_finish(&w, &response_len) != NL_OK)
        return NL_ERR_INVALID;
    return text_encode(qr ? "NEXUSLINK2:" : "nexuslink2:", qr,
                       response_bytes, response_len, out, cap);
}

nl_status nl_pairing_response_open(const char *text,
                                   const nl_prekeys *own_prekeys,
                                   const uint8_t expected_nonce[16],
                                   int64_t now,
                                   nl_device_cert *cert_out,
                                   nl_account_card *card_out)
{
    nl_wire_field_view f[4];
    nl_wire_field_view parts[3];
    size_t response_len = 0;
    size_t count = 0;
    size_t part_count = 0;
    size_t inner_len = 0;
    uint8_t kem_secret[NL_MLKEM1024_SHARED_SECRET_BYTES];
    uint8_t dh[32];
    uint8_t key[NL_KALYNA_KEY_BYTES];
    uint8_t aad[NL_SHA512_BYTES];
    nl_status status;
    if (text == NULL || own_prekeys == NULL ||
        expected_nonce == NULL || cert_out == NULL ||
        card_out == NULL)
        return NL_ERR_INVALID;
    if (text_decode(text, "nexuslink2:", "NEXUSLINK2:", response_bytes,
                    sizeof(response_bytes), &response_len) != NL_OK)
        return NL_ERR_INVALID;
    if (nl_wire_split(response_bytes, response_len, f, 4, 64 * 1024,
                      &count) != NL_OK ||
        count != 4 || f[0].len != 32 ||
        f[1].len != NL_MLKEM1024_CIPHERTEXT_BYTES ||
        f[2].len != NL_KALYNA_NONCE_BYTES)
        return NL_ERR_INVALID;
    status = nl_mlkem1024_decaps(kem_secret, own_prekeys->kem_private,
                                 f[1].data);
    if (status != NL_OK) return NL_ERR_AUTH;
    status = nl_x25519(dh, own_prekeys->x25519_private, f[0].data);
    if (status != NL_OK) {
        nl_wipe(kem_secret, sizeof(kem_secret));
        return NL_ERR_AUTH;
    }
    pairing_aad(expected_nonce, f[0].data, f[1].data, f[1].len, aad);
    status = pairing_key(kem_secret, dh, expected_nonce, key);
    nl_wipe(kem_secret, sizeof(kem_secret));
    nl_wipe(dh, sizeof(dh));
    if (status != NL_OK) return status;
    status = nl_kalyna512_kgcm_decrypt(
        inner_bytes, sizeof(inner_bytes), &inner_len, key, f[2].data,
        aad, sizeof(aad), f[3].data, f[3].len);
    nl_wipe(key, sizeof(key));
    if (status != NL_OK) return NL_ERR_AUTH;
    if (nl_wire_split(inner_bytes, inner_len, parts, 3, 64 * 1024,
                      &part_count) != NL_OK ||
        part_count != 3 || parts[2].len != 16 ||
        memcmp(parts[2].data, expected_nonce, 16) != 0)
        return NL_ERR_AUTH;
    status = nl_device_cert_parse(cert_out, parts[0].data,
                                  parts[0].len);
    if (status != NL_OK) return status;
    return nl_account_card_parse(card_out, parts[1].data, parts[1].len,
                                 now, 1);
}
