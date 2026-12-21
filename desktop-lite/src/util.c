/* SPDX-License-Identifier: CC0-1.0
 * Written for Nexus Desktop Lite; no third-party code. */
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
    /* diff == 0 -> 1, else 0, without a data-dependent branch. */
    return (int)(((uint32_t)diff - 1u) >> 31) & 1;
}
