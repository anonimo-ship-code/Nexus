/* SPDX-License-Identifier: CC0-1.0
 * CLI Nexus Lite fase L2a: hablar con el rele v3 de verdad.
 * Ojo: todabia no hay vault (eso es L2b), asi k la seed de identidad
 * se lee de un archivo k el usuario protege; en cuanto exista el
 * vault con KDF calibrado, este archivo desaparece. La seed nunca se
 * imprime ni se pasa por linea de comandos, solo la ruta.
 *
 * Uso:
 *   nexus-lite inbox-tag <clave-publica-hex> [dias-de-desfase]
 *   nexus-lite claim-pub <seed-file> <tag-hex>
 *   nexus-lite relay-put <relay:host:puerto> <tag-hex> <ttl-s> <archivo>
 *   nexus-lite relay-poll <relay:host:puerto> <seed-file> <tag-hex> [--delete]
 * relay-poll reclama el buzon con la clave efimera, lee una pagina i
 * imprime "seq longitud hex" por blob; con --delete borra lo leido
 * (solo despues de imprimirlo, como el poll de Android borra solo lo
 * aceptado). Sin hilos, buffers fijos: techo Pentium III. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nexus_lite/relay.h"

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex(const char *text, uint8_t *out, size_t out_len)
{
    size_t i;
    if (strlen(text) != out_len * 2) return -1;
    for (i = 0; i < out_len; i++) {
        int hi = hex_value(text[i * 2]);
        int lo = hex_value(text[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void print_hex(const uint8_t *data, size_t len)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; i++) {
        putchar(digits[data[i] >> 4]);
        putchar(digits[data[i] & 15]);
    }
}

/* Seed: 32 bytes crudos o 64 caracteres hex (con salto de linea final). */
static int read_seed(const char *path, uint8_t seed[NL_ED25519_SEED_BYTES])
{
    static uint8_t buffer[128];
    FILE *f = fopen(path, "rb");
    size_t n;
    int rc = -1;
    if (f == NULL) return -1;
    n = fread(buffer, 1, sizeof(buffer), f);
    fclose(f);
    if (n == NL_ED25519_SEED_BYTES) {
        memcpy(seed, buffer, NL_ED25519_SEED_BYTES);
        rc = 0;
    } else {
        while (n > 0 && (buffer[n - 1] == '\n' || buffer[n - 1] == '\r' ||
                         buffer[n - 1] == ' ' || buffer[n - 1] == '\t'))
            n--;
        if (n == NL_ED25519_SEED_BYTES * 2) {
            char text[NL_ED25519_SEED_BYTES * 2 + 1];
            memcpy(text, buffer, n);
            text[n] = '\0';
            rc = parse_hex(text, seed, NL_ED25519_SEED_BYTES);
            nl_wipe(text, sizeof(text));
        }
    }
    nl_wipe(buffer, sizeof(buffer));
    return rc;
}

static int cmd_inbox_tag(int argc, char **argv)
{
    uint8_t public_key[NL_ED25519_PUBLIC_BYTES];
    uint8_t tag[NL_TAG_BYTES];
    int64_t when = nl_now_millis();
    if (argc < 3 || parse_hex(argv[2], public_key, sizeof(public_key)) != 0)
        return 2;
    if (argc > 3) when += (int64_t)atol(argv[3]) * 86400000LL;
    if (nl_inbox_tag(public_key, when, tag) != NL_OK) return 1;
    print_hex(tag, sizeof(tag));
    putchar('\n');
    return 0;
}

static int cmd_claim_pub(int argc, char **argv)
{
    uint8_t seed[NL_ED25519_SEED_BYTES];
    uint8_t claim_seed[NL_ED25519_SEED_BYTES];
    uint8_t claim_public[NL_ED25519_PUBLIC_BYTES];
    uint8_t tag[NL_TAG_BYTES];
    int rc = 1;
    if (argc < 4 || parse_hex(argv[3], tag, sizeof(tag)) != 0) return 2;
    if (read_seed(argv[2], seed) != 0) return 1;
    if (nl_relay_claim_seed(seed, tag, claim_seed, claim_public) == NL_OK) {
        print_hex(claim_public, sizeof(claim_public));
        putchar('\n');
        rc = 0;
    }
    nl_wipe(seed, sizeof(seed));
    nl_wipe(claim_seed, sizeof(claim_seed));
    return rc;
}

static int cmd_relay_put(int argc, char **argv)
{
    static uint8_t blob[NL_MAX_BLOB_BYTES];
    nl_relay_addr addr;
    uint8_t tag[NL_TAG_BYTES];
    FILE *f;
    size_t n;
    if (argc < 6) return 2;
    if (nl_relay_parse_addr(argv[2], &addr) != NL_OK) return 2;
    if (parse_hex(argv[3], tag, sizeof(tag)) != 0) return 2;
    f = fopen(argv[5], "rb");
    if (f == NULL) return 1;
    n = fread(blob, 1, sizeof(blob), f);
    if (fgetc(f) != EOF) { /* mas grande k el frame legitimo mas grande */
        fclose(f);
        return 1;
    }
    fclose(f);
    if (nl_relay_put(nl_net_call, NULL, &addr, tag,
                     (int32_t)atol(argv[4]), blob, n) != NL_OK)
        return 1;
    puts("guardado en el rele");
    return 0;
}

static int cmd_relay_poll(int argc, char **argv)
{
    static uint8_t reply[NL_MAX_REPLY_BYTES];
    static uint64_t seqs[NL_MAX_DELETE_SEQS];
    nl_relay_addr addr;
    uint8_t seed[NL_ED25519_SEED_BYTES];
    uint8_t claim_seed[NL_ED25519_SEED_BYTES];
    uint8_t tag[NL_TAG_BYTES];
    uint8_t nonce[16];
    size_t reply_len = 0;
    size_t i;
    nl_relay_page page;
    int do_delete = (argc > 5 && strcmp(argv[5], "--delete") == 0);
    int rc = 1;

    if (argc < 5) return 2;
    if (nl_relay_parse_addr(argv[2], &addr) != NL_OK) return 2;
    if (parse_hex(argv[4], tag, sizeof(tag)) != 0) return 2;
    if (read_seed(argv[3], seed) != 0) return 1;
    if (nl_relay_claim_seed(seed, tag, claim_seed, NULL) != NL_OK) goto done;
    /* Reclamar 48 h con la clave efimera, como el poll de Android. */
    if (nl_relay_claim(nl_net_call, NULL, &addr, tag, claim_seed,
                       nl_now_millis() + 48LL * 3600 * 1000) != NL_OK)
        goto done;
    if (nl_random_bytes(nonce, sizeof(nonce)) != 0) goto done;
    if (nl_relay_fetch2(nl_net_call, NULL, &addr, tag, claim_seed, 0,
                        nl_now_millis(), nonce, reply, sizeof(reply),
                        &reply_len, &page) != NL_OK)
        goto done;
    for (i = 0; i < page.count; i++) {
        uint64_t seq;
        const uint8_t *data;
        size_t len;
        if (nl_relay_page_blob(reply, reply_len, i, &seq, &data, &len) != NL_OK)
            goto done;
        printf("%llu %lu ", (unsigned long long)seq, (unsigned long)len);
        print_hex(data, len);
        putchar('\n');
        if (i < NL_MAX_DELETE_SEQS) seqs[i] = seq;
    }
    fflush(stdout);
    if (do_delete && page.count > 0) {
        int32_t deleted = 0;
        size_t count = page.count > NL_MAX_DELETE_SEQS
                           ? NL_MAX_DELETE_SEQS : page.count;
        if (nl_random_bytes(nonce, sizeof(nonce)) != 0) goto done;
        if (nl_relay_delete2(nl_net_call, NULL, &addr, tag, claim_seed,
                             seqs, count, nl_now_millis(), nonce,
                             &deleted) != NL_OK)
            goto done;
        fprintf(stderr, "borrados %ld del buzon\n", (long)deleted);
    }
    rc = 0;
done:
    nl_wipe(seed, sizeof(seed));
    nl_wipe(claim_seed, sizeof(claim_seed));
    nl_wipe(reply, sizeof(reply));
    return rc;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr,
                "uso: nexus-lite inbox-tag|claim-pub|relay-put|relay-poll ...\n");
        return 2;
    }
    if (strcmp(argv[1], "inbox-tag") == 0) return cmd_inbox_tag(argc, argv);
    if (strcmp(argv[1], "claim-pub") == 0) return cmd_claim_pub(argc, argv);
    if (strcmp(argv[1], "relay-put") == 0) return cmd_relay_put(argc, argv);
    if (strcmp(argv[1], "relay-poll") == 0) return cmd_relay_poll(argc, argv);
    fprintf(stderr, "comando desconocido: %s\n", argv[1]);
    return 2;
}
