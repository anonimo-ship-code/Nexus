/* SPDX-License-Identifier: CC0-1.0
 * CLI Nexus Lite fase L2b2: vault con KDF calibrado, identidad,
 * tarjeta v2, contactos i ya send/poll con sesiones de verdad
 * contra los reles v3. Las claves del vault son las mismas k usa
 * Messenger.kt (identity/settings/prekeys/cardState/contact/<id>/
 * cardGen/<id>/session/<hex>/initSeen/<hex>), asi k las sesiones
 * se pueden abrir con el desktop JVM i al reves. Ojo: la clave
 * "outbox" NO es la de Messenger.kt, es un formato propio de Lite
 * (mirar el comentario del outbox mas abajo): si el desktop JVM
 * abre un vault con outbox de Lite, su outbox no se entiende con
 * el nuestro. La contrasena se pide sin eco (o sale de
 * NEXUS_LITE_PASSWORD para CI) i nunca va por argv. Los comandos
 * con seed-file de L2a se quedan para depurar el rele a mano; la
 * seed nunca se imprime.
 *
 * Uso:
 *   nexus-lite init <dir> <alias> [relay:host:puerto ...]
 *   nexus-lite card <dir> [--qr]
 *   nexus-lite whoami <dir>
 *   nexus-lite add-contact <dir> <tarjeta-file|-> [--allow-private]
 *   nexus-lite contacts <dir>
 *   nexus-lite send <dir> <contacto alias|id> <texto...>
 *   nexus-lite poll <dir>
 *   nexus-lite inbox-tag <clave-publica-hex> [dias-de-desfase]
 *   nexus-lite claim-pub <seed-file> <tag-hex>
 *   nexus-lite relay-put <relay:host:puerto> <tag-hex> <ttl-s> <archivo>
 *   nexus-lite relay-poll <relay:host:puerto> <seed-file> <tag-hex> [--delete]
 *
 * send acepta asta 4000 bytes de texto en Lite: el outbox entero
 * tiene k caber en un valor del vault de 32 KiB i con textos mas
 * grandes no ay sitio para la cola. Solo se deposita en direcciones
 * relay: de la tarjeta; el TCP directo todabia no esta en Lite.
 * Sin hilos, sin malloc, buffers fijos: techo Pentium III. */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#endif
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nexus_lite/card.h"
#include "nexus_lite/relay.h"
#include "nexus_lite/session.h"
#include "nexus_lite/vault.h"
#include "nexus_lite/wire.h"

#if !defined(_WIN32)
#include <termios.h>
#include <unistd.h>
#else
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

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


/* ---- estado en el vault (claves de Messenger.kt) -------------------- */

static nl_vault vault;
static nl_identity identity;
static char settings_alias[NL_ALIAS_MAX + 1];
static char settings_relays[8][NL_ADDRESS_MAX + 1];
static size_t settings_relay_count;
static nl_prekeys prekey_sets[3];
static size_t prekey_count;

static int read_password(const char *prompt, char *out, size_t cap)
{
    const char *env = getenv("NEXUS_LITE_PASSWORD");
    size_t len;
    if (env != NULL) {
        if (strlen(env) >= cap) return -1;
        memcpy(out, env, strlen(env) + 1);
        return 0;
    }
    fputs(prompt, stderr);
    fflush(stderr);
#if defined(_WIN32)
    {
        HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
        DWORD mode = 0;
        int have_mode = GetConsoleMode(input, &mode) != 0;
        if (have_mode) SetConsoleMode(input, mode & ~ENABLE_ECHO_INPUT);
        if (fgets(out, (int)cap, stdin) == NULL) {
            if (have_mode) SetConsoleMode(input, mode);
            return -1;
        }
        if (have_mode) SetConsoleMode(input, mode);
        fputc('\n', stderr);
    }
#else
    {
        struct termios old_termios;
        struct termios quiet;
        int have_termios = tcgetattr(STDIN_FILENO, &old_termios) == 0;
        if (have_termios) {
            quiet = old_termios;
            quiet.c_lflag &= ~(unsigned)ECHO;
            tcsetattr(STDIN_FILENO, TCSANOW, &quiet);
        }
        if (fgets(out, (int)cap, stdin) == NULL) {
            if (have_termios) tcsetattr(STDIN_FILENO, TCSANOW, &old_termios);
            return -1;
        }
        if (have_termios) tcsetattr(STDIN_FILENO, TCSANOW, &old_termios);
        fputc('\n', stderr);
    }
#endif
    len = strlen(out);
    while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r'))
        out[--len] = '\0';
    return len > 0 ? 0 : -1;
}

static int open_vault(const char *dir, int create)
{
    static char password[256];
    int rc;
    if (read_password(create ? "Contraseña nueva para el vault: "
                             : "Contraseña: ",
                      password, sizeof(password)) != 0)
        return -1;
    if (create && getenv("NEXUS_LITE_PASSWORD") == NULL) {
        static char again[256];
        if (read_password("Otra vez: ", again, sizeof(again)) != 0 ||
            strcmp(password, again) != 0) {
            nl_wipe(password, sizeof(password));
            nl_wipe(again, sizeof(again));
            fprintf(stderr, "las contraseñas no coinciden\n");
            return -1;
        }
        nl_wipe(again, sizeof(again));
    }
    if (create && strlen(password) < 12) {
        /* KDF calibrado con suelo: la contraseña larga compensa. */
        fprintf(stderr, "contraseña demasiado corta: minimo 12\n");
        nl_wipe(password, sizeof(password));
        return -1;
    }
    rc = nl_vault_open(&vault, dir, (const uint8_t *)password,
                       strlen(password), create, 0) == NL_OK ? 0 : -1;
    nl_wipe(password, sizeof(password));
    if (rc != 0) fprintf(stderr, "no se pudo abrir el vault\n");
    return rc;
}

static int load_identity_settings(void)
{
    static uint8_t raw[NL_VAULT_VALUE_MAX];
    size_t len = 0;
    nl_wire_field_view f[4];
    size_t count = 0;
    if (nl_vault_get(&vault, "identity", raw, sizeof(raw), &len) != NL_OK ||
        nl_wire_split(raw, len, f, 4, 8192, &count) != NL_OK || count != 2 ||
        f[0].len != NL_IDENTITY_ID_BYTES ||
        f[1].len != NL_ED25519_SEED_BYTES ||
        nl_identity_restore(&identity, f[0].data, f[1].data) != NL_OK)
        return -1;
    memcpy(settings_alias, "NEXUS", 6);
    settings_relay_count = 0;
    if (nl_vault_get(&vault, "settings", raw, sizeof(raw), &len) == NL_OK &&
        nl_wire_split(raw, len, f, 4, 8192, &count) == NL_OK && count >= 3) {
        size_t n = f[0].len > NL_ALIAS_MAX ? NL_ALIAS_MAX : f[0].len;
        const char *p;
        const char *end;
        memcpy(settings_alias, f[0].data, n);
        settings_alias[n] = '\0';
        p = (const char *)f[2].data;
        end = p + f[2].len;
        while (p < end && settings_relay_count < 8) {
            const char *nl = memchr(p, '\n', (size_t)(end - p));
            size_t line = nl == NULL ? (size_t)(end - p) : (size_t)(nl - p);
            if (line > 0 && line <= NL_ADDRESS_MAX) {
                memcpy(settings_relays[settings_relay_count], p, line);
                settings_relays[settings_relay_count][line] = '\0';
                settings_relay_count++;
            }
            p = nl == NULL ? end : nl + 1;
        }
    }
    nl_wipe(raw, sizeof(raw));
    return 0;
}

static int save_prekeys(void)
{
    static uint8_t raw[NL_VAULT_VALUE_MAX];
    static uint8_t entry[8192];
    static uint8_t one[8192];
    nl_wire_writer outer;
    size_t i;
    size_t len = 0;
    nl_wire_init(&outer, raw, sizeof(raw));
    for (i = 0; i < prekey_count; i++) {
        nl_wire_writer inner;
        size_t one_len = 0;
        size_t entry_len = 0;
        if (nl_prekeys_serialize(&prekey_sets[i], one, sizeof(one),
                                 &one_len) != NL_OK)
            return -1;
        nl_wire_init(&inner, entry, sizeof(entry));
        nl_wire_long(&inner, prekey_sets[i].created_at);
        nl_wire_field(&inner, one, one_len);
        nl_wire_long(&inner, prekey_sets[i].delete_after);
        if (nl_wire_finish(&inner, &entry_len) != NL_OK) return -1;
        nl_wire_field(&outer, entry, entry_len);
    }
    if (nl_wire_finish(&outer, &len) != NL_OK) return -1;
    return nl_vault_put(&vault, "prekeys", raw, len) == NL_OK ? 0 : -1;
}

static int rotate_prekeys(int64_t now)
{
    uint8_t coins[112];
    int64_t generation = 1;
    size_t i;
    for (i = 0; i < prekey_count; i++) {
        if (prekey_sets[i].bundle.generation >= generation)
            generation = prekey_sets[i].bundle.generation + 1;
    }
    if (prekey_count == 3) {
        nl_wipe(&prekey_sets[2], sizeof(prekey_sets[2]));
        prekey_count = 2;
    }
    memmove(&prekey_sets[1], &prekey_sets[0],
            prekey_count * sizeof(nl_prekeys));
    if (nl_random_bytes(coins, sizeof(coins)) != 0 ||
        nl_prekeys_create(&prekey_sets[0], &identity, generation, now,
                          coins) != NL_OK)
        return -1;
    nl_wipe(coins, sizeof(coins));
    prekey_count++;
    return save_prekeys();
}

static int load_prekeys(int64_t now)
{
    static uint8_t raw[NL_VAULT_VALUE_MAX];
    nl_wire_field_view entries[8];
    size_t count = 0;
    size_t len = 0;
    size_t i;
    prekey_count = 0;
    if (nl_vault_get(&vault, "prekeys", raw, sizeof(raw), &len) == NL_OK &&
        nl_wire_split(raw, len, entries, 8, 8192, &count) == NL_OK) {
        for (i = 0; i < count && prekey_count < 3; i++) {
            nl_wire_field_view f[3];
            size_t fields = 0;
            nl_prekeys *set = &prekey_sets[prekey_count];
            if (nl_wire_split(entries[i].data, entries[i].len, f, 3, 8192,
                              &fields) != NL_OK || fields < 2)
                continue;
            if (nl_prekeys_parse(set, f[1].data, f[1].len) != NL_OK)
                continue;
            set->created_at = f[0].len == 8 ? nl_wire_to_long(f[0].data) : 0;
            set->delete_after =
                fields > 2 && f[2].len == 8 ? nl_wire_to_long(f[2].data) : 0;
            if (set->bundle.generation < 1 ||
                set->bundle.expires_at <= now ||
                (set->delete_after > 0 && set->delete_after <= now)) {
                nl_wipe(set, sizeof(*set));
                continue;
            }
            prekey_count++;
        }
    }
    nl_wipe(raw, sizeof(raw));
    if (prekey_count == 0 || now - prekey_sets[0].created_at >
                                 7LL * 24 * 3600 * 1000)
        return rotate_prekeys(now);
    return 0;
}

static int load_state(int64_t now)
{
    return load_identity_settings() == 0 && load_prekeys(now) == 0 ? 0 : -1;
}

static int my_card(nl_card *card, int64_t now)
{
    static uint8_t hash_input[4096];
    static uint8_t bundle_bytes[2048];
    static uint8_t address_bytes[8 * 132];
    static uint8_t raw[1024];
    uint8_t digest[NL_SHA512_BYTES];
    char content_hash[129];
    const char *addresses[8];
    char relay_addresses[8][NL_ADDRESS_MAX + 8];
    size_t bundle_len = 0;
    size_t address_len = 0;
    size_t hash_len = 0;
    size_t i;
    int64_t generation = 1;
    int64_t issued_at = now;
    int64_t expires_at;
    nl_wire_writer w;
    size_t len = 0;

    for (i = 0; i < settings_relay_count; i++) {
        snprintf(relay_addresses[i], sizeof(relay_addresses[i]), "relay:%s",
                 settings_relays[i]);
        addresses[i] = relay_addresses[i];
    }
    if (nl_bundle_serialize(&prekey_sets[0].bundle, bundle_bytes,
                            sizeof(bundle_bytes), &bundle_len) != NL_OK)
        return -1;
    nl_wire_init(&w, address_bytes, sizeof(address_bytes));
    for (i = 0; i < settings_relay_count; i++)
        nl_wire_text(&w, addresses[i]);
    if (nl_wire_finish(&w, &address_len) != NL_OK) return -1;
    /* Mismo hash de contenido k Messenger.myCard sin dispositivos. */
    nl_wire_init(&w, hash_input, sizeof(hash_input));
    nl_wire_text(&w, settings_alias);
    nl_wire_field(&w, bundle_bytes, bundle_len);
    nl_wire_field(&w, address_bytes, address_len);
    nl_wire_long(&w, 0);
    nl_wire_field(&w, NULL, 0);
    if (nl_wire_finish(&w, &hash_len) != NL_OK ||
        nl_sha512(digest, hash_input, hash_len) != NL_OK)
        return -1;
    for (i = 0; i < 64; i++) {
        static const char digits[] = "0123456789abcdef";
        content_hash[i * 2] = digits[digest[i] >> 4];
        content_hash[i * 2 + 1] = digits[digest[i] & 15];
    }
    content_hash[128] = '\0';
    if (nl_vault_get(&vault, "cardState", raw, sizeof(raw), &len) == NL_OK) {
        nl_wire_field_view f[4];
        size_t count = 0;
        if (nl_wire_split(raw, len, f, 4, 8192, &count) == NL_OK &&
            count == 4 && f[0].len == 8 && f[1].len == 8 && f[2].len == 8) {
            generation = nl_wire_to_long(f[0].data) + 1;
            if (f[3].len == 128 &&
                memcmp(f[3].data, content_hash, 128) == 0 &&
                nl_wire_to_long(f[2].data) > now) {
                generation = nl_wire_to_long(f[0].data);
                issued_at = nl_wire_to_long(f[1].data);
            }
        }
    }
    expires_at = issued_at + NL_CARD_LIFETIME_MILLIS;
    if (expires_at > prekey_sets[0].bundle.expires_at)
        expires_at = prekey_sets[0].bundle.expires_at;
    nl_wire_init(&w, raw, sizeof(raw));
    nl_wire_long(&w, generation);
    nl_wire_long(&w, issued_at);
    nl_wire_long(&w, expires_at);
    nl_wire_text(&w, content_hash);
    if (nl_wire_finish(&w, &len) != NL_OK ||
        nl_vault_put(&vault, "cardState", raw, len) != NL_OK)
        return -1;
    return nl_card_issue(card, &identity, settings_alias,
                         &prekey_sets[0].bundle, addresses,
                         settings_relay_count, issued_at, expires_at,
                         generation) == NL_OK ? 0 : -1;
}

static int cmd_init(int argc, char **argv)
{
    uint8_t random48[48];
    static uint8_t raw[8192];
    nl_wire_writer w;
    size_t len = 0;
    size_t i;
    int rc = 1;
    if (argc < 4) return 2;
    if (open_vault(argv[2], 1) != 0) return 1;
    if (nl_vault_has(&vault, "identity")) {
        fprintf(stderr, "ya hay una identidad en ese vault\n");
        goto done;
    }
    if (nl_random_bytes(random48, sizeof(random48)) != 0 ||
        nl_identity_from_random(&identity, random48) != NL_OK)
        goto done;
    nl_wipe(random48, sizeof(random48));
    nl_vault_batch_begin(&vault);
    nl_wire_init(&w, raw, sizeof(raw));
    nl_wire_field(&w, identity.id, NL_IDENTITY_ID_BYTES);
    nl_wire_field(&w, identity.seed, NL_ED25519_SEED_BYTES);
    if (nl_wire_finish(&w, &len) != NL_OK ||
        nl_vault_put(&vault, "identity", raw, len) != NL_OK)
        goto done;
    {
        static char relays[8 * (NL_ADDRESS_MAX + 1)];
        size_t at = 0;
        relays[0] = '\0';
        for (i = 4; i < (size_t)argc && i < 12; i++) {
            const char *relay = argv[i];
            size_t relay_len;
            if (strncmp(relay, "relay:", 6) == 0) relay += 6;
            relay_len = strlen(relay);
            if (at + relay_len + 2 > sizeof(relays)) goto done;
            if (at > 0) relays[at++] = '\n';
            memcpy(relays + at, relay, relay_len);
            at += relay_len;
            relays[at] = '\0';
        }
        nl_wire_init(&w, raw, sizeof(raw));
        nl_wire_text(&w, argv[3]);
        nl_wire_text(&w, "47110");
        nl_wire_text(&w, relays);
        nl_wire_text(&w, "");
        if (nl_wire_finish(&w, &len) != NL_OK ||
            nl_vault_put(&vault, "settings", raw, len) != NL_OK)
            goto done;
    }
    if (nl_vault_batch_end(&vault) != NL_OK) goto done;
    if (load_state(nl_now_millis()) != 0) goto done;
    {
        char id[33];
        char fingerprint[72];
        nl_contact_id(identity.public_key, id);
        nl_fingerprint(identity.public_key, fingerprint);
        printf("identidad creada: %s\n%s\n", id, fingerprint);
        printf("kdf: %lu iteraciones\n", (unsigned long)vault.iterations);
    }
    rc = 0;
done:
    nl_vault_close(&vault);
    nl_wipe(&identity, sizeof(identity));
    return rc;
}

static int cmd_card(int argc, char **argv)
{
    static nl_card card;
    static char text[NL_CARD_TEXT_MAX];
    int rc = 1;
    if (argc < 3) return 2;
    if (open_vault(argv[2], 0) != 0) return 1;
    if (load_state(nl_now_millis()) == 0 &&
        my_card(&card, nl_now_millis()) == 0 &&
        nl_card_to_text(&card, argc > 3 && strcmp(argv[3], "--qr") == 0,
                        text, sizeof(text)) == NL_OK) {
        puts(text);
        rc = 0;
    }
    nl_vault_close(&vault);
    nl_wipe(&identity, sizeof(identity));
    return rc;
}

static int cmd_whoami(int argc, char **argv)
{
    char id[33];
    char fingerprint[72];
    int rc = 1;
    if (argc < 3) return 2;
    if (open_vault(argv[2], 0) != 0) return 1;
    if (load_identity_settings() == 0) {
        nl_contact_id(identity.public_key, id);
        nl_fingerprint(identity.public_key, fingerprint);
        printf("%s %s\n%s\n", settings_alias, id, fingerprint);
        rc = 0;
    }
    nl_vault_close(&vault);
    nl_wipe(&identity, sizeof(identity));
    return rc;
}

static int cmd_add_contact(int argc, char **argv)
{
    static char text[NL_CARD_TEXT_MAX];
    static nl_card card;
    static uint8_t raw[NL_CARD_BYTES_MAX + 1024];
    FILE *f;
    size_t len;
    int allow_private = argc > 4 && strcmp(argv[4], "--allow-private") == 0;
    int rc = 1;
    int64_t now = nl_now_millis();
    char id[33];
    char key_name[64];
    size_t i;
    if (argc < 4) return 2;
    f = strcmp(argv[3], "-") == 0 ? stdin : fopen(argv[3], "rb");
    if (f == NULL) return 1;
    len = fread(text, 1, sizeof(text) - 1, f);
    if (f != stdin) fclose(f);
    text[len] = '\0';
    if (nl_card_from_text(&card, text) != NL_OK) {
        fprintf(stderr, "tarjeta no valida\n");
        return 1;
    }
    for (i = 0; i < card.address_count; i++) {
        if (nl_address_private(card.addresses[i]) && !allow_private) {
            fprintf(stderr,
                    "la tarjeta trae direcciones privadas; repite con "
                    "--allow-private si te fias\n");
            return 1;
        }
    }
    if (open_vault(argv[2], 0) != 0) return 1;
    if (load_identity_settings() != 0) goto done;
    nl_contact_id(card.bundle.identity_key, id);
    if (memcmp(card.bundle.identity_key, identity.public_key, 32) == 0) {
        fprintf(stderr, "esa tarjeta es la tuya\n");
        goto done;
    }
    snprintf(key_name, sizeof(key_name), "cardGen/%s", id);
    {
        int64_t highest = 0;
        size_t value_len = 0;
        if (nl_vault_get(&vault, key_name, raw, sizeof(raw),
                         &value_len) == NL_OK && value_len == 8)
            highest = nl_wire_to_long(raw);
        if (card.version < 2 && highest > 0) {
            fprintf(stderr, "una tarjeta v1 no sustituye a una v2\n");
            goto done;
        }
        if (card.generation < highest) {
            fprintf(stderr, "generacion vieja: posible rollback\n");
            goto done;
        }
    }
    if (card.version >= 2) {
        if (!nl_bundle_usable_at(&card.bundle, now)) {
            fprintf(stderr, "prekeys caducadas: pide una tarjeta fresca\n");
            goto done;
        }
        if (card.expires_at <= now) {
            fprintf(stderr, "tarjeta caducada\n");
            goto done;
        }
        if (card.issued_at > now + 24LL * 3600 * 1000) {
            fprintf(stderr, "tarjeta fechada en el futuro\n");
            goto done;
        }
    }
    {
        static uint8_t card_bytes[NL_CARD_BYTES_MAX];
        size_t card_len = 0;
        nl_wire_writer w;
        char contact_name[64];
        int verified = 0;
        /* Si ya existia i no cambio, se conserva el verificado. */
        snprintf(contact_name, sizeof(contact_name), "contact/%s", id);
        if (nl_vault_get(&vault, contact_name, raw, sizeof(raw),
                         &len) == NL_OK) {
            nl_wire_field_view f[5];
            size_t count = 0;
            if (nl_wire_split(raw, len, f, 5, 8192, &count) == NL_OK &&
                count > 4) {
                /* Contacto con tarjeta de cuenta v3 (desktop JVM): en
                 * L2b1 no se toca, para no perder sus dispositivos. */
                fprintf(stderr, "contacto v3: se gestiona en L3\n");
                goto done;
            }
            if (nl_wire_split(raw, len, f, 5, 8192, &count) == NL_OK &&
                count >= 4 && f[2].len == 1) {
                static nl_card old;
                if (nl_card_parse(&old, f[1].data, f[1].len) == NL_OK &&
                    strcmp(old.alias, card.alias) == 0 &&
                    old.address_count == card.address_count)
                    verified = f[2].data[0] == 1;
            }
        }
        if (nl_card_serialize(&card, card_bytes, sizeof(card_bytes),
                              &card_len) != NL_OK)
            goto done;
        nl_wire_init(&w, raw, sizeof(raw));
        nl_wire_text(&w, card.alias);
        nl_wire_field(&w, card_bytes, card_len);
        nl_wire_byte(&w, (uint8_t)(verified ? 1 : 0));
        nl_wire_byte(&w, 0);
        if (nl_wire_finish(&w, &len) != NL_OK) goto done;
        nl_vault_batch_begin(&vault);
        if (nl_vault_put(&vault, contact_name, raw, len) != NL_OK)
            goto done;
        if (card.generation > 0) {
            uint8_t gen[8];
            nl_wire_long_bytes(card.generation, gen);
            if (nl_vault_put(&vault, key_name, gen, sizeof(gen)) != NL_OK)
                goto done;
        }
        if (nl_vault_batch_end(&vault) != NL_OK) goto done;
    }
    {
        char fingerprint[72];
        nl_fingerprint(card.bundle.identity_key, fingerprint);
        printf("contacto guardado: %s %s\n%s\n", card.alias, id,
               fingerprint);
    }
    rc = 0;
done:
    nl_vault_close(&vault);
    nl_wipe(&identity, sizeof(identity));
    return rc;
}

static int cmd_contacts(int argc, char **argv)
{
    size_t i;
    int rc = 1;
    if (argc < 3) return 2;
    if (open_vault(argv[2], 0) != 0) return 1;
    rc = 0;
    for (i = 0; i < nl_vault_count(&vault); i++) {
        const char *name = nl_vault_name_at(&vault, i);
        static uint8_t raw[NL_CARD_BYTES_MAX + 1024];
        size_t len = 0;
        nl_wire_field_view f[5];
        size_t count = 0;
        static nl_card card;
        char id[33];
        char fingerprint[72];
        size_t j;
        if (strncmp(name, "contact/", 8) != 0) continue;
        if (nl_vault_get(&vault, name, raw, sizeof(raw), &len) != NL_OK ||
            nl_wire_split(raw, len, f, 5, 8192, &count) != NL_OK ||
            count < 4 || nl_card_parse(&card, f[1].data, f[1].len) != NL_OK) {
            printf("%s (no se pudo leer)\n", name + 8);
            continue;
        }
        nl_contact_id(card.bundle.identity_key, id);
        nl_fingerprint(card.bundle.identity_key, fingerprint);
        printf("%s %s%s\n  %s\n", card.alias, id,
               f[2].len == 1 && f[2].data[0] == 1 ? " verificado" : "",
               fingerprint);
        for (j = 0; j < card.address_count; j++)
            printf("  %s\n", card.addresses[j]);
    }
    nl_vault_close(&vault);
    return rc;
}

/* ---- send/poll con sesiones (fase L2b2) ---------------------------- */
/* Todo fijo i sin malloc, como el resto: 32 contactos escaneados, 16
 * sesiones vivas i 8 items de outbox como mucho en la CLI. Si el
 * vault trae mas sesiones de las k caben aki se dice claro i no se
 * toca nada, k truncar en silencio dejaria mensajes sin buzon. */
#define CLI_MAX_CONTACTS 32u
#define CLI_MAX_SESSIONS 16u
#define CLI_MAX_OUTBOX_ITEMS 8u
#define CLI_TEXT_MAX_BYTES 4000u
#define CLI_PLAIN_MAX_BYTES (8192u + 1u) /* tipo + 8192 de texto */
#define CLI_PACKET_MAX_BYTES 8192u
#define CLI_FRAME_MAX_BYTES 8192u
#define CLI_REKEY_MAX_BYTES 4096u
#define CLI_DAY_MILLIS (24LL * 3600 * 1000)
#define CLI_OUTBOX_TTL_MILLIS (7LL * CLI_DAY_MILLIS)
#define CLI_SESSION_MAX_AGE_MILLIS (14LL * CLI_DAY_MILLIS)
#define CLI_RELAY_TTL_SECONDS (7 * 24 * 3600)

typedef struct {
    char id[33];
    char alias[NL_ALIAS_MAX + 1];
    nl_card card;
} cli_contact;

typedef struct {
    int used;
    char contact_id[33];
    char hex[33];
    uint8_t device_key[NL_ED25519_PUBLIC_BYTES];
    uint8_t init[NL_INITIATION_MAX];
    size_t init_len; /* 0 = sesion establecida, ya no va INIT delante */
    nl_session session;
} cli_session_entry;

/* Outbox propio de Lite, OJO: no es el outbox de Messenger.kt.
 * Clave "outbox" = Wire de items; cada item es
 *   Wire(contactId, sessionHex, frame, wireIdHex,
 *        byte awaitReceipt, byte transportState, long expires)
 * con los textos en utf8/hex como se ven, el frame tal cual sale
 * por el cable (byte 1 INIT o byte 2 DATA delante) i expires en
 * milisegundos. Maximo 8 items i el valor entero tiene k caber en
 * los 32 KiB de un valor del vault. Las sesiones si son las de
 * Messenger.kt; el outbox no, i por eso si al cargar un item no
 * tiene esta forma exacta se para sin tocar la clave, no sea k
 * sea el outbox del desktop JVM i lo machaquemos. */
typedef struct {
    char contact_id[33];
    char session_hex[33];
    uint8_t frame[CLI_FRAME_MAX_BYTES];
    size_t frame_len;
    char wire_id[33];
    uint8_t await_receipt;
    uint8_t transport_state; /* 0 en cola, 2 guardado en un rele */
    int64_t expires;
} cli_outbox_item;

static cli_contact cli_contacts[CLI_MAX_CONTACTS];
static size_t cli_contact_count;
static cli_session_entry cli_sessions[CLI_MAX_SESSIONS];
static cli_outbox_item cli_outbox[CLI_MAX_OUTBOX_ITEMS];
static size_t cli_outbox_count;

static void hex_encode(const uint8_t *data, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; i++) {
        out[i * 2] = digits[data[i] >> 4];
        out[i * 2 + 1] = digits[data[i] & 15];
    }
    out[len * 2] = '\0';
}

static int is_hex_text(const char *text, size_t len)
{
    size_t i;
    if (strlen(text) != len) return 0;
    for (i = 0; i < len; i++)
        if (hex_value(text[i]) < 0) return 0;
    return 1;
}

static int field_to_text(char *out, size_t cap, nl_wire_field_view field)
{
    if (field.len >= cap) return -1;
    if (field.len > 0 && memchr(field.data, '\0', field.len) != NULL)
        return -1;
    memcpy(out, field.data, field.len);
    out[field.len] = '\0';
    return 0;
}

static cli_contact *find_contact_id(const char *id)
{
    size_t i;
    for (i = 0; i < cli_contact_count; i++)
        if (strcmp(cli_contacts[i].id, id) == 0) return &cli_contacts[i];
    return NULL;
}

static cli_session_entry *free_session_slot(void)
{
    size_t i;
    for (i = 0; i < CLI_MAX_SESSIONS; i++)
        if (!cli_sessions[i].used) return &cli_sessions[i];
    return NULL;
}

static cli_session_entry *find_session_hex(const char *hex)
{
    size_t i;
    for (i = 0; i < CLI_MAX_SESSIONS; i++)
        if (cli_sessions[i].used &&
            strcmp(cli_sessions[i].hex, hex) == 0)
            return &cli_sessions[i];
    return NULL;
}

static void remove_session_entry(cli_session_entry *entry)
{
    if (entry == NULL || !entry->used) return;
    nl_session_wipe(&entry->session);
    nl_wipe(entry, sizeof(*entry));
}

static void wipe_all_sessions(void)
{
    size_t i;
    for (i = 0; i < CLI_MAX_SESSIONS; i++)
        remove_session_entry(&cli_sessions[i]);
}

static int load_contacts(void)
{
    size_t i;
    size_t scanned = 0;
    cli_contact_count = 0;
    for (i = 0; i < nl_vault_count(&vault); i++) {
        const char *name = nl_vault_name_at(&vault, i);
        static uint8_t raw[NL_CARD_BYTES_MAX + 1024];
        size_t len = 0;
        nl_wire_field_view f[5];
        size_t count = 0;
        cli_contact *contact;
        if (name == NULL || strncmp(name, "contact/", 8) != 0) continue;
        scanned++;
        if (scanned > CLI_MAX_CONTACTS) {
            fprintf(stderr, "demasiados contactos para Lite: maximo %u\n",
                    CLI_MAX_CONTACTS);
            return -1;
        }
        if (nl_vault_get(&vault, name, raw, sizeof(raw), &len) != NL_OK ||
            nl_wire_split(raw, len, f, 5, 8192, &count) != NL_OK ||
            count < 4) {
            fprintf(stderr, "contacto %s no se pudo leer, se salta\n",
                    name + 8);
            continue;
        }
        if (count > 4) {
            /* Contacto con tarjeta de cuenta v3: eso es L3, aki no se
             * parsea a medias ni se pierde de vista sin decirlo. */
            fprintf(stderr,
                    "contacto %s con tarjeta v3: en Lite todabia no, "
                    "se salta\n", name + 8);
            continue;
        }
        contact = &cli_contacts[cli_contact_count];
        memset(contact, 0, sizeof(*contact));
        if (nl_card_parse(&contact->card, f[1].data, f[1].len) != NL_OK) {
            fprintf(stderr, "tarjeta de %s no valida, se salta\n",
                    name + 8);
            continue;
        }
        nl_contact_id(contact->card.bundle.identity_key, contact->id);
        if (strcmp(name + 8, contact->id) != 0) {
            fprintf(stderr, "contacto %s no cuadra con su tarjeta, "
                            "se salta\n", name + 8);
            continue;
        }
        if (find_contact_id(contact->id) != NULL) continue;
        /* El alias guardado manda sobre el de la tarjeta, como en
         * Messenger.kt: igual lo renombraste en local. */
        if (f[0].len == 0 ||
            field_to_text(contact->alias, sizeof(contact->alias),
                          f[0]) != 0)
            memcpy(contact->alias, contact->card.alias,
                   sizeof(contact->alias));
        cli_contact_count++;
    }
    return 0;
}

/* Carga las sesiones del vault (claves session/<hex32>, valor
 * Wire(contactId, export, init o vacio, deviceKey32), igual k
 * Messenger.kt) i borra las de mas de 14 dias, k ya no valen ni
 * para abrir: las muertas no resucitan. */
static int load_sessions(int64_t now)
{
    static char names[NL_VAULT_MAX_ENTRIES][NL_VAULT_NAME_MAX + 1];
    static uint8_t raw[NL_VAULT_VALUE_MAX];
    static int dead_flags[NL_VAULT_MAX_ENTRIES];
    size_t name_count = 0;
    size_t i;
    int too_many = 0;
    int dead = 0;
    memset(dead_flags, 0, sizeof(dead_flags));
    for (i = 0; i < nl_vault_count(&vault); i++) {
        const char *name = nl_vault_name_at(&vault, i);
        if (name == NULL || strncmp(name, "session/", 8) != 0) continue;
        if (name_count < NL_VAULT_MAX_ENTRIES) {
            memcpy(names[name_count], name, strlen(name) + 1);
            name_count++;
        }
    }
    for (i = 0; i < name_count; i++) {
        static cli_session_entry scratch;
        nl_wire_field_view f[4];
        size_t count = 0;
        size_t len = 0;
        cli_session_entry *slot;
        cli_contact *contact;
        memset(&scratch, 0, sizeof(scratch));
        if (nl_vault_get(&vault, names[i], raw, sizeof(raw), &len) !=
                NL_OK ||
            nl_wire_split(raw, len, f, 4, NL_SESSION_EXPORT_MAX,
                          &count) != NL_OK ||
            count < 3 ||
            field_to_text(scratch.contact_id,
                          sizeof(scratch.contact_id), f[0]) != 0 ||
            !is_hex_text(scratch.contact_id, 32) ||
            f[2].len > NL_INITIATION_MAX ||
            (count > 3 && f[3].len != NL_ED25519_PUBLIC_BYTES)) {
            fprintf(stderr, "sesion %s no se pudo leer, se deja "
                            "en el vault sin tocar\n", names[i] + 8);
            continue;
        }
        if (nl_session_restore(&scratch.session, f[1].data,
                               f[1].len) != NL_OK) {
            fprintf(stderr, "sesion %s no se pudo restaurar, se deja "
                            "en el vault sin tocar\n", names[i] + 8);
            nl_session_wipe(&scratch.session);
            continue;
        }
        if (now - nl_session_created_at(&scratch.session) >
            CLI_SESSION_MAX_AGE_MILLIS) {
            nl_session_wipe(&scratch.session);
            nl_wipe(&scratch, sizeof(scratch));
            dead_flags[i] = 1;
            dead = 1;
            continue; /* se borra abajo, en batch */
        }
        slot = free_session_slot();
        if (slot == NULL) {
            too_many = 1;
            nl_session_wipe(&scratch.session);
            nl_wipe(&scratch, sizeof(scratch));
            continue; /* esta no se borra, solo no cabe */
        }
        memcpy(slot, &scratch, sizeof(*slot));
        slot->used = 1;
        if (is_hex_text(names[i] + 8, 32)) {
            memcpy(slot->hex, names[i] + 8, 33);
        } else {
            hex_encode(nl_session_id(&slot->session), 16, slot->hex);
        }
        slot->init_len = f[2].len;
        if (slot->init_len > 0) memcpy(slot->init, f[2].data, slot->init_len);
        contact = find_contact_id(slot->contact_id);
        if (count > 3)
            memcpy(slot->device_key, f[3].data, sizeof(slot->device_key));
        else if (contact != NULL)
            memcpy(slot->device_key, contact->card.bundle.identity_key,
                   sizeof(slot->device_key));
        nl_session_wipe(&scratch.session);
        nl_wipe(&scratch, sizeof(scratch));
    }
    nl_wipe(raw, sizeof(raw));
    if (dead) {
        nl_vault_batch_begin(&vault);
        for (i = 0; i < name_count; i++)
            if (dead_flags[i]) nl_vault_delete(&vault, names[i]);
        if (nl_vault_batch_end(&vault) != NL_OK) {
            fprintf(stderr, "no se pudieron borrar las sesiones "
                            "caducadas del vault\n");
            return -1;
        }
    }
    if (too_many) {
        fprintf(stderr, "demasiadas sesiones vivas para Lite: "
                        "maximo %u\n", CLI_MAX_SESSIONS);
        return -1;
    }
    return 0;
}

static int save_session_entry(cli_session_entry *entry)
{
    static uint8_t exported[NL_SESSION_EXPORT_MAX];
    static uint8_t raw[NL_VAULT_VALUE_MAX];
    size_t exported_len = 0;
    size_t len = 0;
    char key_name[64];
    nl_wire_writer w;
    if (nl_session_export(&entry->session, exported, sizeof(exported),
                          &exported_len) != NL_OK)
        return -1;
    nl_wire_init(&w, raw, sizeof(raw));
    nl_wire_text(&w, entry->contact_id);
    nl_wire_field(&w, exported, exported_len);
    nl_wire_field(&w, entry->init, entry->init_len);
    nl_wire_field(&w, entry->device_key, sizeof(entry->device_key));
    if (nl_wire_finish(&w, &len) != NL_OK) return -1;
    snprintf(key_name, sizeof(key_name), "session/%s", entry->hex);
    return nl_vault_put(&vault, key_name, raw, len) == NL_OK ? 0 : -1;
}

/* Lo k ocuparia un item ya serializado, con su prefijo de fuera. */
static size_t outbox_item_wire_len(size_t frame_len)
{
    size_t inner = (4 + 32) + (4 + 32) + (4 + frame_len) + (4 + 32) +
                   (4 + 1) + (4 + 1) + (4 + 8);
    return 4 + inner;
}

static size_t outbox_wire_len(void)
{
    size_t i;
    size_t total = 0;
    for (i = 0; i < cli_outbox_count; i++)
        total += outbox_item_wire_len(cli_outbox[i].frame_len);
    return total;
}

static void outbox_remove_at(size_t index)
{
    if (index >= cli_outbox_count) return;
    nl_wipe(&cli_outbox[index], sizeof(cli_outbox[index]));
    if (index + 1 < cli_outbox_count)
        memmove(&cli_outbox[index], &cli_outbox[index + 1],
                (cli_outbox_count - index - 1) * sizeof(cli_outbox_item));
    cli_outbox_count--;
    nl_wipe(&cli_outbox[cli_outbox_count],
            sizeof(cli_outbox[cli_outbox_count]));
}

static size_t outbox_remove_wire(const char *wire_id)
{
    size_t i = 0;
    size_t removed = 0;
    while (i < cli_outbox_count) {
        if (strcmp(cli_outbox[i].wire_id, wire_id) == 0) {
            outbox_remove_at(i);
            removed++;
        } else {
            i++;
        }
    }
    return removed;
}

static size_t prune_outbox(int64_t now)
{
    size_t i = 0;
    size_t removed = 0;
    while (i < cli_outbox_count) {
        if (cli_outbox[i].expires <= now) {
            outbox_remove_at(i);
            removed++;
        } else {
            i++;
        }
    }
    return removed;
}

static int save_outbox(void)
{
    static uint8_t raw[NL_VAULT_VALUE_MAX];
    static uint8_t item_raw[CLI_FRAME_MAX_BYTES + 256];
    nl_wire_writer outer;
    size_t len = 0;
    size_t i;
    if (cli_outbox_count == 0)
        return nl_vault_delete(&vault, "outbox") == NL_OK ? 0 : -1;
    if (outbox_wire_len() > NL_VAULT_VALUE_MAX) return -1;
    nl_wire_init(&outer, raw, sizeof(raw));
    for (i = 0; i < cli_outbox_count; i++) {
        nl_wire_writer inner;
        size_t item_len = 0;
        nl_wire_init(&inner, item_raw, sizeof(item_raw));
        nl_wire_text(&inner, cli_outbox[i].contact_id);
        nl_wire_text(&inner, cli_outbox[i].session_hex);
        nl_wire_field(&inner, cli_outbox[i].frame,
                      cli_outbox[i].frame_len);
        nl_wire_text(&inner, cli_outbox[i].wire_id);
        nl_wire_byte(&inner, cli_outbox[i].await_receipt);
        nl_wire_byte(&inner, cli_outbox[i].transport_state);
        nl_wire_long(&inner, cli_outbox[i].expires);
        if (nl_wire_finish(&inner, &item_len) != NL_OK) return -1;
        nl_wire_field(&outer, item_raw, item_len);
    }
    if (nl_wire_finish(&outer, &len) != NL_OK) return -1;
    return nl_vault_put(&vault, "outbox", raw, len) == NL_OK ? 0 : -1;
}

static int load_outbox(int64_t now)
{
    static uint8_t raw[NL_VAULT_VALUE_MAX];
    nl_wire_field_view items[CLI_MAX_OUTBOX_ITEMS];
    size_t count = 0;
    size_t len = 0;
    size_t i;
    cli_outbox_count = 0;
    memset(cli_outbox, 0, sizeof(cli_outbox));
    if (!nl_vault_has(&vault, "outbox")) return 0;
    if (nl_vault_get(&vault, "outbox", raw, sizeof(raw), &len) != NL_OK ||
        nl_wire_split(raw, len, items, CLI_MAX_OUTBOX_ITEMS,
                      NL_VAULT_VALUE_MAX, &count) != NL_OK) {
        fprintf(stderr, "el outbox del vault no es el de Lite o no "
                        "cabe: no lo toco\n");
        return -1;
    }
    for (i = 0; i < count; i++) {
        nl_wire_field_view f[7];
        size_t fields = 0;
        cli_outbox_item *item = &cli_outbox[cli_outbox_count];
        if (nl_wire_split(items[i].data, items[i].len, f, 7,
                          CLI_FRAME_MAX_BYTES, &fields) != NL_OK ||
            fields != 7 ||
            field_to_text(item->contact_id, sizeof(item->contact_id),
                          f[0]) != 0 ||
            !is_hex_text(item->contact_id, 32) ||
            field_to_text(item->session_hex,
                          sizeof(item->session_hex), f[1]) != 0 ||
            !is_hex_text(item->session_hex, 32) ||
            f[2].len == 0 || f[2].len > CLI_FRAME_MAX_BYTES ||
            (f[2].data[0] != 1 && f[2].data[0] != 2) ||
            field_to_text(item->wire_id, sizeof(item->wire_id),
                          f[3]) != 0 ||
            !is_hex_text(item->wire_id, 32) ||
            f[4].len != 1 || f[4].data[0] > 1 ||
            f[5].len != 1 || f[5].data[0] > 2 ||
            f[6].len != 8) {
            fprintf(stderr, "el outbox del vault no es el de Lite "
                            "(igual es el de Messenger): no lo toco\n");
            cli_outbox_count = 0;
            memset(cli_outbox, 0, sizeof(cli_outbox));
            return -1;
        }
        memcpy(item->frame, f[2].data, f[2].len);
        item->frame_len = f[2].len;
        item->await_receipt = f[4].data[0];
        item->transport_state = f[5].data[0];
        item->expires = nl_wire_to_long(f[6].data);
        cli_outbox_count++;
    }
    nl_wipe(raw, sizeof(raw));
    prune_outbox(now); /* en memoria; se guarda con el siguiente save */
    return 0;
}

/* Encola un frame ya sellado. Devuelve el indice o -1 si no cabe:
 * ni mas de 8 items ni un valor de mas de 32 KiB, i se dice claro
 * en vez de tirar el mensaje a la basura en silencio. */
static int enqueue_outbox(const char *contact_id, const char *session_hex,
                          const uint8_t *frame, size_t frame_len,
                          const char *wire_id, int await_receipt,
                          int64_t expires)
{
    cli_outbox_item *item;
    if (cli_outbox_count >= CLI_MAX_OUTBOX_ITEMS ||
        frame_len == 0 || frame_len > CLI_FRAME_MAX_BYTES ||
        outbox_wire_len() + outbox_item_wire_len(frame_len) >
            NL_VAULT_VALUE_MAX) {
        fprintf(stderr, "outbox lleno: maximo %u items i %u KiB en "
                        "el vault, espera a k salga algo o caduque\n",
                CLI_MAX_OUTBOX_ITEMS, NL_VAULT_VALUE_MAX / 1024);
        return -1;
    }
    item = &cli_outbox[cli_outbox_count];
    memset(item, 0, sizeof(*item));
    memcpy(item->contact_id, contact_id, strlen(contact_id) + 1);
    memcpy(item->session_hex, session_hex, strlen(session_hex) + 1);
    memcpy(item->frame, frame, frame_len);
    item->frame_len = frame_len;
    memcpy(item->wire_id, wire_id, strlen(wire_id) + 1);
    item->await_receipt = (uint8_t)(await_receipt ? 1 : 0);
    item->transport_state = 0;
    item->expires = expires;
    return (int)cli_outbox_count++;
}

/* Sesion i outbox se guardan juntos en batch: sellar avanza el
 * contador, asi k si el frame sale pero la sesion no se guarda,
 * al reiniciar se reusaria el contador con otro texto. Eso no. */
static int save_session_and_outbox(cli_session_entry *entry)
{
    int rc = 0;
    nl_vault_batch_begin(&vault);
    if (save_session_entry(entry) != 0) rc = -1;
    if (rc == 0 && save_outbox() != 0) rc = -1;
    if (nl_vault_batch_end(&vault) != NL_OK) rc = -1;
    return rc;
}

/* Sella un payload en la sesion i encola el frame k sale, sin
 * guardar nada todabia: el ke llama guarda sesion+outbox en batch
 * antes de depositar o de dar el mensaje por bueno. Si la sesion
 * aun lleva init, el frame es tipo 1 con Wire(init, paquete); si
 * ya esta establecida, tipo 2 con el paquete a pelo, como
 * Messenger.kt. Devuelve el indice en el outbox o -1. */
static int seal_and_enqueue(cli_session_entry *entry,
                            const uint8_t *payload, size_t payload_len,
                            int await_receipt, int seal_pending,
                            int64_t now, char wire_id_out[33])
{
    static uint8_t packet[CLI_PACKET_MAX_BYTES];
    static uint8_t frame[CLI_FRAME_MAX_BYTES];
    uint8_t msg_id[16];
    size_t packet_len = 0;
    size_t frame_len = 0;
    nl_status status;
    if (seal_pending)
        status = nl_session_seal_pending(&entry->session, payload,
                                         payload_len, now, packet,
                                         sizeof(packet), &packet_len,
                                         msg_id);
    else
        status = nl_session_seal(&entry->session, payload, payload_len,
                                 now, packet, sizeof(packet),
                                 &packet_len, msg_id);
    if (status != NL_OK) {
        fprintf(stderr, "no se pudo sellar el mensaje\n");
        return -1;
    }
    if (entry->init_len > 0) {
        nl_wire_writer w;
        size_t inner_len = 0;
        frame[0] = 1;
        nl_wire_init(&w, frame + 1, sizeof(frame) - 1);
        nl_wire_field(&w, entry->init, entry->init_len);
        nl_wire_field(&w, packet, packet_len);
        if (nl_wire_finish(&w, &inner_len) != NL_OK) {
            fprintf(stderr, "el frame INIT no cabe en Lite\n");
            return -1;
        }
        frame_len = 1 + inner_len;
    } else {
        if (packet_len + 1 > sizeof(frame)) {
            fprintf(stderr, "el frame no cabe en Lite\n");
            return -1;
        }
        frame[0] = 2;
        memcpy(frame + 1, packet, packet_len);
        frame_len = 1 + packet_len;
    }
    hex_encode(msg_id, sizeof(msg_id), wire_id_out);
    return enqueue_outbox(entry->contact_id, entry->hex, frame,
                          frame_len, wire_id_out, await_receipt,
                          now + CLI_OUTBOX_TTL_MILLIS);
}

/* Recibo DELIVERED: payload byte 2 || Wire(msgId16, byte 1). */
static int enqueue_receipt(cli_session_entry *entry,
                           const uint8_t msg_id[16], int64_t now)
{
    static uint8_t payload[64];
    char wire_id[33];
    nl_wire_writer w;
    size_t inner_len = 0;
    payload[0] = 2;
    nl_wire_init(&w, payload + 1, sizeof(payload) - 1);
    nl_wire_field(&w, msg_id, 16);
    nl_wire_byte(&w, 1);
    if (nl_wire_finish(&w, &inner_len) != NL_OK) return -1;
    return seal_and_enqueue(entry, payload, 1 + inner_len, 0, 0, now,
                            wire_id);
}

/* Deposita en el primer rele relay: de la tarjeta k acepte. Las
 * direcciones tcp: se saltan: Lite todabia no hace TCP directo.
 * Devuelve 1 si algun rele lo guardo, 0 si ninguno. */
static int deposit_frame(cli_contact *contact, const uint8_t tag[NL_TAG_BYTES],
                         const uint8_t *frame, size_t frame_len,
                         int32_t ttl_seconds)
{
    size_t i;
    for (i = 0; i < contact->card.address_count; i++) {
        nl_relay_addr addr;
        if (strncmp(contact->card.addresses[i], "relay:", 6) != 0)
            continue;
        if (nl_relay_parse_addr(contact->card.addresses[i], &addr) !=
            NL_OK)
            continue;
        if (nl_relay_put(nl_net_call, NULL, &addr, tag, ttl_seconds,
                         frame, frame_len) == NL_OK)
            return 1;
    }
    return 0;
}

/* La etiqueta se recalcula al depositar, no se guarda en el item:
 * frame INIT va al buzon de iniciacion del contacto de oi, el
 * resto a la etiqueta de sesion acia el contacto. */
static int deposit_item(cli_outbox_item *item, int64_t now)
{
    cli_contact *contact = find_contact_id(item->contact_id);
    uint8_t tag[NL_TAG_BYTES];
    int64_t ttl;
    if (contact == NULL) {
        fprintf(stderr, "item del outbox para un contacto k ya no "
                        "esta: se keda en cola asta caducar\n");
        return 0;
    }
    if (item->frame[0] == 1) {
        if (nl_inbox_tag(contact->card.bundle.identity_key, now,
                         tag) != NL_OK)
            return 0;
    } else {
        cli_session_entry *entry = find_session_hex(item->session_hex);
        if (entry == NULL) {
            fprintf(stderr, "item del outbox de una sesion k ya no "
                            "esta: se keda en cola asta caducar\n");
            return 0;
        }
        nl_session_tag_to_peer(&entry->session, now, tag);
    }
    ttl = (item->expires - now) / 1000;
    if (ttl < 1) return 0;
    if (ttl > CLI_RELAY_TTL_SECONDS) ttl = CLI_RELAY_TTL_SECONDS;
    return deposit_frame(contact, tag, item->frame, item->frame_len,
                         (int32_t)ttl);
}

/* Una pasada de entrega: intenta PUT de cada item en cola. Sin
 * awaitReceipt el item sale al aceptarlo un rele; con awaitReceipt
 * se keda marcado transportState=2 asta el recibo o la caducidad
 * de 7 dias, i ya depositado no se re-deposita en esta pasada ni
 * en las siguientes: el formato Lite no tiene campo de reintento
 * como el receiptRetryAt de Messenger.kt, asi k si el blob o el
 * recibo se pierden, el item caduca en cola sin reenviarse. */
static int flush_outbox(int64_t now)
{
    size_t i = 0;
    int deposited = 0;
    if (prune_outbox(now) > 0 && save_outbox() != 0) {
        fprintf(stderr, "no se pudo guardar el outbox\n");
        return -1;
    }
    while (i < cli_outbox_count) {
        cli_outbox_item *item = &cli_outbox[i];
        if (item->transport_state != 0) {
            i++; /* ya esta en un rele, esperando recibo */
            continue;
        }
        if (!deposit_item(item, now)) {
            i++;
            continue;
        }
        deposited++;
        if (item->await_receipt) {
            item->transport_state = 2;
            i++;
        } else {
            outbox_remove_at(i);
        }
        if (save_outbox() != 0) {
            fprintf(stderr, "depositado pero no se pudo guardar el "
                            "outbox: igual se re-deposita luego\n");
            return -1;
        }
    }
    return deposited;
}

static int id_equal_ci(const char *a, const char *b)
{
    size_t i;
    if (strlen(a) != strlen(b)) return 0;
    for (i = 0; a[i] != '\0'; i++) {
        char ca = a[i];
        char cb = b[i];
        if (ca >= 'A' && ca <= 'F') ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'F') cb = (char)(cb - 'A' + 'a');
        if (ca != cb) return 0;
    }
    return 1;
}

static int cmd_send(int argc, char **argv)
{
    static uint8_t payload[CLI_TEXT_MAX_BYTES + 1];
    static uint8_t offer_payload[CLI_REKEY_MAX_BYTES + 1];
    int64_t now = nl_now_millis();
    cli_contact *contact = NULL;
    cli_session_entry *entry = NULL;
    size_t text_len = 0;
    size_t i;
    int matches = 0;
    int rekey_due = 0;
    int offer_index = -1;
    int text_index = -1;
    int deposited = 0;
    int outbox_dirty = 0;
    char wire_id[33];
    int rc = 1;

    if (argc < 5) return 2;
    for (i = 4; i < (size_t)argc; i++) {
        size_t word_len = strlen(argv[i]);
        if (i > 4) text_len += 1;
        text_len += word_len;
    }
    if (text_len == 0 || text_len > CLI_TEXT_MAX_BYTES) {
        fprintf(stderr, "texto de %lu bytes: en Lite el maximo es "
                        "%u, por k el outbox entero tiene k caber en "
                        "un valor del vault de 32 KiB\n",
                (unsigned long)text_len, CLI_TEXT_MAX_BYTES);
        return 2;
    }
    if (open_vault(argv[2], 0) != 0) return 1;
    if (load_state(now) != 0 || load_contacts() != 0 ||
        load_sessions(now) != 0 || load_outbox(now) != 0)
        goto done;
    /* Contacto por alias exacto o por id; si el alias de uno es el
     * id de otro, ambiguo i no se manda a ciegas. */
    for (i = 0; i < cli_contact_count; i++) {
        if (strcmp(cli_contacts[i].alias, argv[3]) == 0 ||
            (is_hex_text(argv[3], 32) &&
             id_equal_ci(cli_contacts[i].id, argv[3]))) {
            contact = &cli_contacts[i];
            matches++;
        }
    }
    if (matches == 0) {
        fprintf(stderr, "contacto no encontrado: %s\n", argv[3]);
        goto done;
    }
    if (matches > 1) {
        fprintf(stderr, "contacto ambiguo: %s casa con %d contactos, "
                        "usa el id\n", argv[3], matches);
        goto done;
    }
    /* Sesion activa no caducada mas reciente del contacto, o una
     * nueba si no ay ninguna k valga. */
    for (i = 0; i < CLI_MAX_SESSIONS; i++) {
        cli_session_entry *candidate = &cli_sessions[i];
        if (!candidate->used ||
            strcmp(candidate->contact_id, contact->id) != 0 ||
            nl_session_expired(&candidate->session, now))
            continue;
        if (entry == NULL ||
            nl_session_created_at(&candidate->session) >
                nl_session_created_at(&entry->session))
            entry = candidate;
    }
    if (entry == NULL) {
        if (!nl_bundle_usable_at(&contact->card.bundle, now)) {
            fprintf(stderr, "la tarjeta de %s ya no vale para "
                            "iniciar sesion: pide una fresca\n",
                    contact->alias);
            goto done;
        }
        entry = free_session_slot();
        if (entry == NULL) {
            fprintf(stderr, "sin sitio para una sesion nueba: "
                            "maximo %u en Lite\n", CLI_MAX_SESSIONS);
            goto done;
        }
        memset(entry, 0, sizeof(*entry));
        if (nl_session_initiate(&entry->session, &identity,
                                &contact->card.bundle, now, entry->init,
                                sizeof(entry->init),
                                &entry->init_len) != NL_OK) {
            fprintf(stderr, "no se pudo iniciar la sesion con %s\n",
                    contact->alias);
            nl_session_wipe(&entry->session);
            memset(entry, 0, sizeof(*entry));
            entry = NULL;
            goto done;
        }
        entry->used = 1;
        memcpy(entry->contact_id, contact->id, sizeof(entry->contact_id));
        memcpy(entry->device_key, contact->card.bundle.identity_key,
               sizeof(entry->device_key));
        hex_encode(nl_session_id(&entry->session), 16, entry->hex);
    }
    /* Si toca rekey i la sesion ya esta establecida, la oferta va
     * encolada primero i sellada en la cadena actual, como en
     * Messenger.kt; el texto va detras. */
    if (entry->init_len == 0 &&
        nl_session_rekey_due(&entry->session, now, 0))
        rekey_due = 1;
    if (cli_outbox_count + (rekey_due ? 2u : 1u) >
            CLI_MAX_OUTBOX_ITEMS ||
        outbox_wire_len() +
                outbox_item_wire_len(text_len + 512 + entry->init_len) +
                (rekey_due ? outbox_item_wire_len(3072) : 0) >
            NL_VAULT_VALUE_MAX) {
        fprintf(stderr, "outbox lleno: espera a k salga algo o "
                        "caduque antes de mandar mas\n");
        goto done;
    }
    if (rekey_due) {
        size_t offer_len = 0;
        char offer_wire_id[33];
        offer_payload[0] = 5;
        if (nl_session_make_rekey_offer(&entry->session, now,
                                        offer_payload + 1,
                                        sizeof(offer_payload) - 1,
                                        &offer_len) == NL_OK &&
            offer_len > 0) {
            offer_index = seal_and_enqueue(entry, offer_payload,
                                           1 + offer_len, 0, 0, now,
                                           offer_wire_id);
            if (offer_index < 0) goto done; /* nada guardado aun */
        } else {
            fprintf(stderr, "tocaba rekey pero no se pudo acer la "
                            "oferta: mando el texto igual\n");
        }
    }
    payload[0] = 1;
    {
        size_t at = 1;
        for (i = 4; i < (size_t)argc; i++) {
            size_t word_len = strlen(argv[i]);
            if (i > 4) payload[at++] = ' ';
            memcpy(payload + at, argv[i], word_len);
            at += word_len;
        }
    }
    text_index = seal_and_enqueue(entry, payload, 1 + text_len, 1, 0,
                                  now, wire_id);
    nl_wipe(payload, sizeof(payload));
    if (text_index < 0) goto done; /* nada guardado ni depositado */
    /* Primero guardar sesion+outbox en batch, despues depositar:
     * si se cae entre medias, el item keda en cola i se reintenta
     * en el poll, en vez de salir un frame con el contador sin
     * guardar. */
    if (save_session_and_outbox(entry) != 0) {
        fprintf(stderr, "no se pudo guardar la sesion i el outbox: "
                        "no deposito nada\n");
        goto done;
    }
    if (offer_index >= 0) {
        if (deposit_item(&cli_outbox[offer_index], now)) {
            outbox_remove_at((size_t)offer_index);
            text_index--;
            outbox_dirty = 1;
        } else {
            fprintf(stderr, "la oferta de rekey no entro en ningun "
                            "rele: keda en cola para el poll\n");
        }
    }
    if (deposit_item(&cli_outbox[text_index], now)) {
        cli_outbox[text_index].transport_state = 2;
        deposited = 1;
        outbox_dirty = 1;
    }
    if (outbox_dirty && save_outbox() != 0)
        fprintf(stderr, "ojo: no se pudo guardar el estado del "
                        "outbox tras depositar\n");
    printf("mensaje %s: %s\n", wire_id,
           deposited ? "en el rele" : "en cola");
    if (deposited) {
        rc = 0;
    } else {
        int has_relay = 0;
        for (i = 0; i < contact->card.address_count; i++)
            if (strncmp(contact->card.addresses[i], "relay:", 6) == 0)
                has_relay = 1;
        fprintf(stderr, has_relay
                            ? "ningun rele de la tarjeta acepto el "
                              "mensaje: keda en cola i saldra en el "
                              "proximo poll\n"
                            : "la tarjeta no trae direcciones relay: "
                              "i Lite todabia no hace TCP directo: "
                              "keda en cola\n");
        rc = 1;
    }
done:
    nl_wipe(payload, sizeof(payload));
    nl_wipe(offer_payload, sizeof(offer_payload));
    wipe_all_sessions();
    nl_wipe(cli_outbox, sizeof(cli_outbox));
    nl_vault_close(&vault);
    nl_wipe(&identity, sizeof(identity));
    return rc;
}

/* K se ace con un blob del rele: aceptado, duplicado e invalido
 * (incluido caducado, k la sesion lo rechaza como invalido) se
 * borran del buzon; desconocido e interno se conservan, por si el
 * contacto se añade luego o el fallo era nuestro. */
typedef enum {
    CLI_FRAME_ACCEPT,
    CLI_FRAME_DUPLICATE,
    CLI_FRAME_INVALID,
    CLI_FRAME_UNKNOWN,
    CLI_FRAME_INTERNAL
} cli_frame_result;

static cli_session_entry *find_session_route(const uint8_t *packet,
                                             size_t packet_len)
{
    size_t i;
    for (i = 0; i < CLI_MAX_SESSIONS; i++)
        if (cli_sessions[i].used &&
            nl_session_matches_route(&cli_sessions[i].session, packet,
                                     packet_len))
            return &cli_sessions[i];
    return NULL;
}

static void init_seen_key(const uint8_t *init, size_t init_len,
                          char key_name[64])
{
    static const char domain[] = "NEXUS/v4/init-seen";
    nl_sha512_ctx ctx;
    uint8_t digest[NL_SHA512_BYTES];
    char hex[33];
    nl_sha512_init(&ctx);
    nl_sha512_update(&ctx, (const uint8_t *)domain, strlen(domain));
    nl_sha512_update(&ctx, init, init_len);
    nl_sha512_final(&ctx, digest);
    hex_encode(digest, 16, hex);
    snprintf(key_name, 64, "initSeen/%s", hex);
}

static void prune_init_seen(int64_t now)
{
    static char names[NL_VAULT_MAX_ENTRIES][NL_VAULT_NAME_MAX + 1];
    size_t name_count = 0;
    size_t i;
    int dead = 0;
    for (i = 0; i < nl_vault_count(&vault); i++) {
        const char *name = nl_vault_name_at(&vault, i);
        if (name == NULL || strncmp(name, "initSeen/", 9) != 0) continue;
        if (name_count < NL_VAULT_MAX_ENTRIES) {
            memcpy(names[name_count], name, strlen(name) + 1);
            name_count++;
        }
    }
    nl_vault_batch_begin(&vault);
    for (i = 0; i < name_count; i++) {
        uint8_t raw[8];
        size_t len = 0;
        if (nl_vault_get(&vault, names[i], raw, sizeof(raw), &len) !=
                NL_OK ||
            len != 8 || nl_wire_to_long(raw) <= now) {
            nl_vault_delete(&vault, names[i]);
            dead = 1;
        }
    }
    if (nl_vault_batch_end(&vault) != NL_OK && dead)
        fprintf(stderr, "no se pudieron podar los initSeen "
                        "caducados\n");
}

/* Abre un paquete en su sesion i ace lo k diga el payload:
 * 1 texto, 2 recibo, 5/6/7 rekey offer/accept/confirm. La sesion
 * se guarda tras cada open i tras cada seal de respuesta. */
static cli_frame_result process_packet(cli_session_entry *entry,
                                       const uint8_t *packet,
                                       size_t packet_len, int64_t now)
{
    static uint8_t plain[CLI_PLAIN_MAX_BYTES];
    static uint8_t response[CLI_REKEY_MAX_BYTES + 1];
    static uint8_t rekey_bytes[CLI_REKEY_MAX_BYTES];
    uint8_t msg_id[16];
    size_t plain_len = 0;
    nl_status status;
    cli_contact *contact;
    cli_frame_result result = CLI_FRAME_INVALID;

    status = nl_session_open(&entry->session, packet, packet_len, now,
                             plain, sizeof(plain), &plain_len, msg_id);
    if (status == NL_SESSION_REPLAY) {
        /* Duplicado: se reenvia el recibo DELIVERED siempre k la
         * sesion sea de un contacto conocido. Messenger.kt solo lo
         * reenvia si el mensaje consta en la conversacion; en Lite
         * no ay conversacion guardada, asi k se reenvia siempre:
         * es la diferencia documentada, i el recibo no dice nada
         * k el remitente no sepa ya. */
        if (find_contact_id(entry->contact_id) != NULL) {
            int enqueued = enqueue_receipt(entry, msg_id, now);
            int saved = enqueued >= 0
                            ? save_session_and_outbox(entry)
                            : save_session_entry(entry);
            if (saved != 0)
                fprintf(stderr, "no se pudo guardar la sesion/el "
                                "recibo reenviado\n");
        }
        return CLI_FRAME_DUPLICATE;
    }
    if (status != NL_OK) return CLI_FRAME_INVALID;
    if (entry->init_len > 0) entry->init_len = 0; /* ya contesto */
    if (save_session_entry(entry) != 0) {
        fprintf(stderr, "no se pudo guardar la sesion tras abrir: "
                        "conservo el blob\n");
        result = CLI_FRAME_INTERNAL;
        goto done;
    }
    if (plain_len == 0) {
        result = CLI_FRAME_INVALID;
        goto done;
    }
    contact = find_contact_id(entry->contact_id);
    if (contact == NULL) {
        fprintf(stderr, "mensaje de una sesion sin contacto "
                        "conocido: conservo el blob\n");
        result = CLI_FRAME_UNKNOWN;
        goto done;
    }
    switch (plain[0]) {
    case 1: { /* TEXT: byte 1 || utf8 */
        if (plain_len < 2) {
            result = CLI_FRAME_INVALID;
            break;
        }
        printf("%s: ", contact->alias);
        fwrite(plain + 1, 1, plain_len - 1, stdout);
        putchar('\n');
        fflush(stdout);
        if (enqueue_receipt(entry, msg_id, now) < 0 ||
            save_session_and_outbox(entry) != 0)
            fprintf(stderr, "texto recibido pero el recibo no se "
                            "pudo encolar/guardar\n");
        result = CLI_FRAME_ACCEPT;
        break;
    }
    case 2: { /* RECEIPT: byte 2 || Wire(msgId16, byte kind) */
        nl_wire_field_view f[2];
        size_t count = 0;
        char receipt_id[33];
        if (nl_wire_split(plain + 1, plain_len - 1, f, 2, 64,
                          &count) != NL_OK ||
            count != 2 || f[0].len != 16 || f[1].len != 1 ||
            (f[1].data[0] != 1 && f[1].data[0] != 2)) {
            result = CLI_FRAME_INVALID;
            break;
        }
        hex_encode(f[0].data, 16, receipt_id);
        if (outbox_remove_wire(receipt_id) > 0 && save_outbox() != 0)
            fprintf(stderr, "recibo recibido pero no se pudo "
                            "guardar el outbox\n");
        printf("recibo %s: %s %s\n",
               f[1].data[0] == 2 ? "leido" : "entregado",
               contact->alias, receipt_id);
        fflush(stdout);
        result = CLI_FRAME_ACCEPT;
        break;
    }
    case 5:   /* REKEY_OFFER -> accept sellado normal */
    case 6:   /* REKEY_ACCEPT -> confirm con seal_pending */
    case 7: { /* REKEY_CONFIRM -> ack sellado normal */
        size_t out_len = 0;
        char wire_id[33];
        int response_type = plain[0] == 5 ? 6 : 7;
        int seal_pending = plain[0] == 6;
        if (plain[0] == 5)
            status = nl_session_handle_rekey_offer(
                &entry->session, plain + 1, plain_len - 1, now,
                rekey_bytes, sizeof(rekey_bytes), &out_len);
        else if (plain[0] == 6)
            status = nl_session_handle_rekey_accept(
                &entry->session, plain + 1, plain_len - 1, now,
                rekey_bytes, sizeof(rekey_bytes), &out_len);
        else
            status = nl_session_verify_rekey_confirm(
                &entry->session, plain + 1, plain_len - 1, rekey_bytes,
                sizeof(rekey_bytes), &out_len);
        if (status != NL_OK) {
            fprintf(stderr, "rekey tipo %u rechazado por la sesion\n",
                    plain[0]);
            save_session_entry(entry);
            result = CLI_FRAME_INVALID;
            break;
        }
        if (out_len > 0) {
            response[0] = (uint8_t)response_type;
            memcpy(response + 1, rekey_bytes, out_len);
            if (seal_and_enqueue(entry, response, 1 + out_len, 0,
                                 seal_pending, now, wire_id) < 0)
                fprintf(stderr, "respuesta de rekey no encolada\n");
        }
        if (save_session_and_outbox(entry) != 0)
            fprintf(stderr, "no se pudo guardar la sesion tras el "
                            "rekey\n");
        result = CLI_FRAME_ACCEPT;
        break;
    }
    default:
        fprintf(stderr, "payload tipo %u no soportado en Lite\n",
                plain[0]);
        result = CLI_FRAME_INVALID;
        break;
    }
done:
    nl_wipe(plain, sizeof(plain));
    nl_wipe(response, sizeof(response));
    nl_wipe(rekey_bytes, sizeof(rekey_bytes));
    return result;
}

static cli_frame_result process_frame(const uint8_t *frame,
                                      size_t frame_len, int64_t now)
{
    if (frame_len < 2 || frame_len > NL_MAX_BLOB_BYTES)
        return CLI_FRAME_INVALID;
    if (frame[0] == 2) {
        cli_session_entry *entry;
        if (frame_len - 1 > 16384) return CLI_FRAME_INVALID;
        entry = find_session_route(frame + 1, frame_len - 1);
        if (entry == NULL) return CLI_FRAME_UNKNOWN;
        return process_packet(entry, frame + 1, frame_len - 1, now);
    }
    if (frame[0] != 1) return CLI_FRAME_INVALID;
    {
        nl_wire_field_view parts[2];
        size_t count = 0;
        const uint8_t *init;
        size_t init_len;
        const uint8_t *packet;
        size_t packet_len;
        cli_session_entry *known;
        cli_session_entry *entry;
        cli_contact *contact;
        uint8_t sender_identity[NL_ED25519_PUBLIC_BYTES];
        char sender_id[33];
        char seen_key[64];
        size_t prekey_index = 0;
        int accepted = 0;
        cli_frame_result result;
        size_t i;

        if (nl_wire_split(frame + 1, frame_len - 1, parts, 2, 16384,
                          &count) != NL_OK ||
            count != 2 || parts[0].len == 0 ||
            parts[0].len > NL_INITIATION_MAX || parts[1].len == 0 ||
            parts[1].len > 16384)
            return CLI_FRAME_INVALID;
        init = parts[0].data;
        init_len = parts[0].len;
        packet = parts[1].data;
        packet_len = parts[1].len;
        /* Si una sesion viva reconoce la ruta, es un INIT repetido
         * i se trata como paquete normal. */
        known = find_session_route(packet, packet_len);
        if (known != NULL)
            return process_packet(known, packet, packet_len, now);
        prune_init_seen(now);
        init_seen_key(init, init_len, seen_key);
        if (nl_vault_has(&vault, seen_key))
            return CLI_FRAME_DUPLICATE;
        entry = free_session_slot();
        if (entry == NULL) {
            fprintf(stderr, "sin sitio para una sesion nueba "
                            "(maximo %u): conservo el blob\n",
                    CLI_MAX_SESSIONS);
            return CLI_FRAME_INTERNAL;
        }
        memset(entry, 0, sizeof(*entry));
        for (i = 0; i < prekey_count; i++) {
            if (nl_session_accept(&entry->session, &prekey_sets[i],
                                  init, init_len, now,
                                  sender_identity) == NL_OK) {
                prekey_index = i;
                accepted = 1;
                break;
            }
            nl_session_wipe(&entry->session);
            memset(entry, 0, sizeof(*entry));
        }
        if (!accepted) return CLI_FRAME_INVALID;
        if (!nl_session_matches_route(&entry->session, packet,
                                      packet_len)) {
            nl_session_wipe(&entry->session);
            memset(entry, 0, sizeof(*entry));
            return CLI_FRAME_INVALID;
        }
        nl_contact_id(sender_identity, sender_id);
        contact = find_contact_id(sender_id);
        if (contact == NULL) {
            /* Remitente desconocido: se conserva el blob por si el
             * contacto se añade luego, i no se guarda ni la sesion
             * ni el initSeen. */
            fprintf(stderr, "iniciacion de un remitente no conocido "
                            "(%s): conservo el blob\n", sender_id);
            nl_session_wipe(&entry->session);
            memset(entry, 0, sizeof(*entry));
            return CLI_FRAME_UNKNOWN;
        }
        /* Sesion nueba pendiente asta k el primer paquete abra bien:
         * asta entonces no se da por buena ni se marca initSeen. */
        entry->used = 1;
        memcpy(entry->contact_id, sender_id, sizeof(entry->contact_id));
        memcpy(entry->device_key, sender_identity,
               sizeof(entry->device_key));
        hex_encode(nl_session_id(&entry->session), 16, entry->hex);
        entry->init_len = 0;
        result = process_packet(entry, packet, packet_len, now);
        if (result == CLI_FRAME_ACCEPT ||
            result == CLI_FRAME_DUPLICATE) {
            uint8_t expiry_raw[8];
            /* Sin la fecha de la iniciacion a mano, el initSeen se
             * guarda 7 dias desde oi, k cubre la ventana de
             * aceptacion entera de sobra. */
            nl_wire_long_bytes(now + 7LL * CLI_DAY_MILLIS, expiry_raw);
            nl_vault_batch_begin(&vault);
            nl_vault_put(&vault, seen_key, expiry_raw,
                         sizeof(expiry_raw));
            /* La prekey usada se marca para borrarse en 48 h si no
             * lo estaba ya; en Lite no se rota al momento como en
             * Messenger.kt, se simplifica a esto. */
            if (prekey_sets[prekey_index].delete_after == 0) {
                prekey_sets[prekey_index].delete_after =
                    now + 48LL * 3600 * 1000;
                save_prekeys();
            }
            if (nl_vault_batch_end(&vault) != NL_OK)
                fprintf(stderr, "no se pudo guardar el initSeen\n");
            /* Aportacion efimera del k responde: oferta de rekey
             * forzada enseguida, como en Messenger.kt. */
            if (nl_session_rekey_due(&entry->session, now, 1)) {
                static uint8_t offer_payload[CLI_REKEY_MAX_BYTES + 1];
                size_t offer_len = 0;
                char wire_id[33];
                offer_payload[0] = 5;
                if (nl_session_make_rekey_offer(
                        &entry->session, now, offer_payload + 1,
                        sizeof(offer_payload) - 1, &offer_len) ==
                        NL_OK &&
                    offer_len > 0) {
                    if (seal_and_enqueue(entry, offer_payload,
                                         1 + offer_len, 0, 0, now,
                                         wire_id) < 0 ||
                        save_session_and_outbox(entry) != 0)
                        fprintf(stderr, "oferta de rekey forzada no "
                                        "encolada/guardada\n");
                }
                nl_wipe(offer_payload, sizeof(offer_payload));
            }
        } else {
            char key_name[64];
            snprintf(key_name, sizeof(key_name), "session/%s",
                     entry->hex);
            nl_vault_delete(&vault, key_name);
            remove_session_entry(entry);
        }
        return result;
    }
}

static void add_tag(uint8_t tags[][NL_TAG_BYTES], size_t *count,
                    const uint8_t tag[NL_TAG_BYTES])
{
    size_t i;
    for (i = 0; i < *count; i++)
        if (memcmp(tags[i], tag, NL_TAG_BYTES) == 0) return;
    memcpy(tags[*count], tag, NL_TAG_BYTES);
    (*count)++;
}

static int delete_seqs(const nl_relay_addr *addr,
                       const uint8_t tag[NL_TAG_BYTES],
                       const uint8_t claim_seed[NL_ED25519_SEED_BYTES],
                       const uint64_t *seqs, size_t count, int64_t now)
{
    uint8_t nonce[16];
    int32_t deleted = 0;
    if (count == 0) return 0;
    if (nl_random_bytes(nonce, sizeof(nonce)) != 0) return -1;
    return nl_relay_delete2(nl_net_call, NULL, addr, tag, claim_seed,
                            seqs, count, now, nonce,
                            &deleted) == NL_OK
               ? 0
               : -1;
}

static int cmd_poll(int argc, char **argv)
{
    static uint8_t reply[NL_MAX_REPLY_BYTES];
    static uint64_t seqs[NL_MAX_DELETE_SEQS];
    static uint8_t tags[3 + 2 * CLI_MAX_SESSIONS][NL_TAG_BYTES];
    size_t tag_count = 0;
    size_t relay_order[8];
    int64_t now = nl_now_millis();
    size_t i;
    size_t j;
    long accepted = 0;
    long duplicates = 0;
    long invalid = 0;
    long conserved = 0;
    long fetched = 0;
    int rc = 1;

    if (argc != 3) return 2;
    if (open_vault(argv[2], 0) != 0) return 1;
    if (load_state(now) != 0 || load_contacts() != 0 ||
        load_sessions(now) != 0 || load_outbox(now) != 0)
        goto done;
    /* Buzones: iniciacion de ayer/oi/mañana mas las etiquetas de
     * cada sesion acia mi. Sin duplicados. */
    for (i = 0; i < 3; i++) {
        uint8_t tag[NL_TAG_BYTES];
        int64_t when = now + ((int64_t)i - 1) * CLI_DAY_MILLIS;
        if (nl_inbox_tag(identity.public_key, when, tag) == NL_OK)
            add_tag(tags, &tag_count, tag);
    }
    for (i = 0; i < CLI_MAX_SESSIONS; i++) {
        uint8_t session_tags[2][NL_TAG_BYTES];
        if (!cli_sessions[i].used) continue;
        nl_session_tags_to_me(&cli_sessions[i].session, now,
                              session_tags);
        add_tag(tags, &tag_count, session_tags[0]);
        add_tag(tags, &tag_count, session_tags[1]);
    }
    if (settings_relay_count == 0)
        fprintf(stderr, "sin reles propios en settings: no ay "
                        "buzones k sondear, solo flush del outbox\n");
    /* Orden mezclado de reles i buzones, para k un rele no enlace
     * todos mis buzones por una secuencia fija de consultas. */
    for (i = 0; i < settings_relay_count; i++) relay_order[i] = i;
    for (i = settings_relay_count; i > 1; i--) {
        uint8_t coin = 0;
        size_t swap_with;
        size_t temp;
        if (nl_random_bytes(&coin, 1) != 0) break;
        swap_with = coin % i;
        temp = relay_order[i - 1];
        relay_order[i - 1] = relay_order[swap_with];
        relay_order[swap_with] = temp;
    }
    for (i = tag_count; i > 1; i--) {
        uint8_t coin = 0;
        size_t swap_with;
        uint8_t temp[NL_TAG_BYTES];
        if (nl_random_bytes(&coin, 1) != 0) break;
        swap_with = coin % i;
        memcpy(temp, tags[i - 1], NL_TAG_BYTES);
        memcpy(tags[i - 1], tags[swap_with], NL_TAG_BYTES);
        memcpy(tags[swap_with], temp, NL_TAG_BYTES);
    }
    for (i = 0; i < settings_relay_count; i++) {
        char relay_text[NL_ADDRESS_MAX + 8];
        nl_relay_addr addr;
        snprintf(relay_text, sizeof(relay_text), "relay:%s",
                 settings_relays[relay_order[i]]);
        if (nl_relay_parse_addr(relay_text, &addr) != NL_OK) {
            fprintf(stderr, "rele de settings no valido: %s\n",
                    settings_relays[relay_order[i]]);
            continue;
        }
        for (j = 0; j < tag_count; j++) {
            uint8_t claim_seed[NL_ED25519_SEED_BYTES];
            uint64_t cursor = 0;
            int pages = 0;
            int truncated = 0;
            if (nl_relay_claim_seed(identity.seed, tags[j], claim_seed,
                                    NULL) != NL_OK)
                continue;
            /* Reclamar 48 h con la clave efimera del buzon, nunca
             * con la identidad, como el poll de Android. */
            if (nl_relay_claim(nl_net_call, NULL, &addr, tags[j],
                               claim_seed,
                               now + 48LL * 3600 * 1000) != NL_OK) {
                nl_wipe(claim_seed, sizeof(claim_seed));
                continue;
            }
            while (pages < 32) {
                uint8_t nonce[16];
                size_t reply_len = 0;
                size_t deletable = 0;
                size_t blob_index;
                nl_relay_page page;
                if (nl_random_bytes(nonce, sizeof(nonce)) != 0) break;
                if (nl_relay_fetch2(nl_net_call, NULL, &addr, tags[j],
                                    claim_seed, cursor, now, nonce,
                                    reply, sizeof(reply), &reply_len,
                                    &page) != NL_OK)
                    break;
                fetched++;
                pages++;
                if (page.count == 0) break;
                for (blob_index = 0; blob_index < page.count;
                     blob_index++) {
                    uint64_t seq = 0;
                    const uint8_t *data = NULL;
                    size_t len = 0;
                    cli_frame_result result;
                    if (nl_relay_page_blob(reply, reply_len, blob_index,
                                           &seq, &data, &len) != NL_OK)
                        break;
                    result = process_frame(data, len, now);
                    if (result == CLI_FRAME_ACCEPT) accepted++;
                    else if (result == CLI_FRAME_DUPLICATE) duplicates++;
                    else if (result == CLI_FRAME_INVALID) invalid++;
                    else conserved++;
                    if (result == CLI_FRAME_ACCEPT ||
                        result == CLI_FRAME_DUPLICATE ||
                        result == CLI_FRAME_INVALID) {
                        seqs[deletable++] = seq;
                        if (deletable == NL_MAX_DELETE_SEQS) {
                            if (delete_seqs(&addr, tags[j], claim_seed,
                                            seqs, deletable,
                                            now) != 0)
                                fprintf(stderr, "no se pudieron "
                                                "borrar blobs del "
                                                "buzon\n");
                            deletable = 0;
                        }
                    }
                }
                if (delete_seqs(&addr, tags[j], claim_seed, seqs,
                                deletable, now) != 0)
                    fprintf(stderr, "no se pudieron borrar blobs "
                                    "del buzon\n");
                if (!page.has_more) break;
                if (page.cursor == cursor) break; /* no girar en balde */
                cursor = page.cursor;
                if (pages >= 32) truncated = 1;
            }
            if (truncated)
                fprintf(stderr, "buzon con demasiadas paginas: paro "
                                "en 32, el resto en el proximo poll\n");
            nl_wipe(claim_seed, sizeof(claim_seed));
        }
    }
    /* Todo lo saliente del poll (recibos, rekey, lo k kedaba en
     * cola) sale por el outbox en el flush final. */
    if (flush_outbox(now) < 0) rc = 1;
    else rc = fetched > 0 ? 0 : 1;
    fprintf(stderr,
            "poll: %ld aceptados, %ld duplicados, %ld invalidos, "
            "%ld conservados, %lu en cola\n",
            accepted, duplicates, invalid, conserved,
            (unsigned long)cli_outbox_count);
done:
    nl_wipe(reply, sizeof(reply));
    wipe_all_sessions();
    nl_wipe(cli_outbox, sizeof(cli_outbox));
    nl_vault_close(&vault);
    nl_wipe(&identity, sizeof(identity));
    return rc;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr,
                "uso: nexus-lite init|card|whoami|add-contact|contacts|"
                "send|poll|inbox-tag|claim-pub|relay-put|relay-poll "
                "...\n");
        return 2;
    }
    if (strcmp(argv[1], "init") == 0) return cmd_init(argc, argv);
    if (strcmp(argv[1], "card") == 0) return cmd_card(argc, argv);
    if (strcmp(argv[1], "whoami") == 0) return cmd_whoami(argc, argv);
    if (strcmp(argv[1], "add-contact") == 0)
        return cmd_add_contact(argc, argv);
    if (strcmp(argv[1], "contacts") == 0) return cmd_contacts(argc, argv);
    if (strcmp(argv[1], "send") == 0) return cmd_send(argc, argv);
    if (strcmp(argv[1], "poll") == 0) return cmd_poll(argc, argv);
    if (strcmp(argv[1], "inbox-tag") == 0) return cmd_inbox_tag(argc, argv);
    if (strcmp(argv[1], "claim-pub") == 0) return cmd_claim_pub(argc, argv);
    if (strcmp(argv[1], "relay-put") == 0) return cmd_relay_put(argc, argv);
    if (strcmp(argv[1], "relay-poll") == 0) return cmd_relay_poll(argc, argv);
    fprintf(stderr, "comando desconocido: %s\n", argv[1]);
    return 2;
}
