/* SPDX-License-Identifier: CC0-1.0
 * Wire byte a byte como Wire.kt. Comentarios en el estilo de la casa. */
#include "nexus_lite/wire.h"

#include <string.h>

void nl_wire_init(nl_wire_writer *w, uint8_t *buf, size_t cap)
{
    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    w->error = (buf == NULL && cap > 0) ? 1 : 0;
}

void nl_wire_field(nl_wire_writer *w, const uint8_t *data, size_t len)
{
    uint32_t n;
    if (w->error) return;
    if (len > 0x7fffffffu || (data == NULL && len > 0) ||
        w->cap - w->len < 4 || len > w->cap - w->len - 4) {
        w->error = 1;
        return;
    }
    n = (uint32_t)len;
    w->buf[w->len] = (uint8_t)(n >> 24);
    w->buf[w->len + 1] = (uint8_t)(n >> 16);
    w->buf[w->len + 2] = (uint8_t)(n >> 8);
    w->buf[w->len + 3] = (uint8_t)n;
    w->len += 4;
    if (len > 0) memcpy(w->buf + w->len, data, len);
    w->len += len;
}

void nl_wire_text(nl_wire_writer *w, const char *text)
{
    nl_wire_field(w, (const uint8_t *)text, text == NULL ? 0 : strlen(text));
}

void nl_wire_long_bytes(int64_t value, uint8_t out[8])
{
    uint64_t v = (uint64_t)value;
    int i;
    for (i = 7; i >= 0; i--) {
        out[i] = (uint8_t)(v & 0xffu);
        v >>= 8;
    }
}

void nl_wire_long(nl_wire_writer *w, int64_t value)
{
    uint8_t bytes[8];
    nl_wire_long_bytes(value, bytes);
    nl_wire_field(w, bytes, sizeof(bytes));
}

void nl_wire_byte(nl_wire_writer *w, uint8_t value)
{
    nl_wire_field(w, &value, 1);
}

nl_status nl_wire_finish(const nl_wire_writer *w, size_t *out_len)
{
    if (w->error) return NL_ERR_INVALID;
    if (out_len != NULL) *out_len = w->len;
    return NL_OK;
}

nl_status nl_wire_split(const uint8_t *data, size_t len,
                        nl_wire_field_view *fields, size_t max_fields,
                        size_t max_field_bytes, size_t *out_count)
{
    size_t pos = 0;
    size_t count = 0;
    if (fields == NULL || out_count == NULL || (data == NULL && len > 0))
        return NL_ERR_INVALID;
    while (pos < len) {
        uint32_t n;
        if (count >= max_fields) return NL_ERR_INVALID;
        if (len - pos < 4) return NL_ERR_INVALID;
        n = ((uint32_t)data[pos] << 24) | ((uint32_t)data[pos + 1] << 16) |
            ((uint32_t)data[pos + 2] << 8) | (uint32_t)data[pos + 3];
        pos += 4;
        if (n > max_field_bytes || n > len - pos) return NL_ERR_INVALID;
        fields[count].data = data + pos;
        fields[count].len = n;
        count++;
        pos += n;
    }
    *out_count = count;
    return NL_OK;
}

int64_t nl_wire_to_long(const uint8_t bytes[8])
{
    uint64_t v = 0;
    int i;
    for (i = 0; i < 8; i++) v = (v << 8) | bytes[i];
    return (int64_t)v;
}
