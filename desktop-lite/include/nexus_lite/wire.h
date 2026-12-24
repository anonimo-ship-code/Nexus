/* SPDX-License-Identifier: CC0-1.0
 * Codificacion Wire de Nexus (Wire.kt): cada campo lleva prefijo de
 * longitud de 4 bytes big endian. Sin asignacion dinamica: el ke
 * escribe pone el buffer i el ke parsea recibe punteros dentro del
 * buffer original, sin copiar. Todo lo k llega de fuera se valida
 * entero antes de confiar en ningun campo. */
#ifndef NEXUS_LITE_WIRE_H
#define NEXUS_LITE_WIRE_H

#include <stddef.h>
#include <stdint.h>
#include "nexus_lite/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
    int error; /* se pone a 1 si algo no cabe; ya no se escribe mas */
} nl_wire_writer;

void nl_wire_init(nl_wire_writer *w, uint8_t *buf, size_t cap);
/* Añade un campo con su prefijo. data puede ser NULL si len es 0. */
void nl_wire_field(nl_wire_writer *w, const uint8_t *data, size_t len);
void nl_wire_text(nl_wire_writer *w, const char *text);
void nl_wire_long(nl_wire_writer *w, int64_t value);
void nl_wire_byte(nl_wire_writer *w, uint8_t value);
/* NL_OK i la longitud total, o NL_ERR_INVALID si no cupo todo. */
nl_status nl_wire_finish(const nl_wire_writer *w, size_t *out_len);

typedef struct {
    const uint8_t *data;
    size_t len;
} nl_wire_field_view;

/* Parte data en campos. Falla si ay mas de max_fields, si un campo
 * pasa de max_field_bytes o si un prefijo se sale del buffer. */
nl_status nl_wire_split(const uint8_t *data, size_t len,
                        nl_wire_field_view *fields, size_t max_fields,
                        size_t max_field_bytes, size_t *out_count);

int64_t nl_wire_to_long(const uint8_t bytes[8]);
void nl_wire_long_bytes(int64_t value, uint8_t out[8]);

#ifdef __cplusplus
}
#endif

#endif /* NEXUS_LITE_WIRE_H */
