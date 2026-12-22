/* SPDX-License-Identifier: CC0-1.0
 * Echo para Nexus Desktop Lite; nada de codigo de terceros. */
#include "nexus_lite/crypto.h"

void nl_wipe(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    if (p == NULL) return;
    while (len-- > 0) *p++ = 0;
}

int nl_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    size_t i;
    if (len > 0 && (a == NULL || b == NULL)) return 0;
    for (i = 0; i < len; i++) diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    /* diff == 0 -> 1, si no 0, sin salto ke dependa de los datos. */
    return (int)(((uint32_t)diff - 1u) >> 31) & 1;
}
