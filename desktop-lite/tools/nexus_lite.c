/* SPDX-License-Identifier: CC0-1.0
 * CLI Nexus Lite fase L2b1: vault con KDF calibrado, identidad,
 * tarjeta v2 i contactos, mas lo de L2a para hablar con el rele v3.
 * Las claves del vault son las mismas k usa Messenger.kt
 * (identity/settings/prekeys/cardState/contact/<id>/cardGen/<id>),
 * asi k la carpeta se puede abrir con el desktop JVM. La contrasena
 * se pide sin eco (o sale de NEXUS_LITE_PASSWORD para CI) i nunca
 * va por argv. Los comandos con seed-file de L2a se quedan asta
 * L2b2, cuando el poll salga del vault; la seed nunca se imprime.
 *
 * Uso:
 *   nexus-lite init <dir> <alias> [relay:host:puerto ...]
 *   nexus-lite card <dir> [--qr]
 *   nexus-lite whoami <dir>
 *   nexus-lite add-contact <dir> <tarjeta-file|-> [--allow-private]
 *   nexus-lite contacts <dir>
 *   nexus-lite inbox-tag <clave-publica-hex> [dias-de-desfase]
 *   nexus-lite claim-pub <seed-file> <tag-hex>
 *   nexus-lite relay-put <relay:host:puerto> <tag-hex> <ttl-s> <archivo>
 *   nexus-lite relay-poll <relay:host:puerto> <seed-file> <tag-hex> [--delete]
 * Sin hilos, buffers fijos: techo Pentium III. */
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

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr,
                "uso: nexus-lite init|card|whoami|add-contact|contacts|"
                "inbox-tag|claim-pub|relay-put|relay-poll ...\n");
        return 2;
    }
    if (strcmp(argv[1], "init") == 0) return cmd_init(argc, argv);
    if (strcmp(argv[1], "card") == 0) return cmd_card(argc, argv);
    if (strcmp(argv[1], "whoami") == 0) return cmd_whoami(argc, argv);
    if (strcmp(argv[1], "add-contact") == 0)
        return cmd_add_contact(argc, argv);
    if (strcmp(argv[1], "contacts") == 0) return cmd_contacts(argc, argv);
    if (strcmp(argv[1], "inbox-tag") == 0) return cmd_inbox_tag(argc, argv);
    if (strcmp(argv[1], "claim-pub") == 0) return cmd_claim_pub(argc, argv);
    if (strcmp(argv[1], "relay-put") == 0) return cmd_relay_put(argc, argv);
    if (strcmp(argv[1], "relay-poll") == 0) return cmd_relay_poll(argc, argv);
    fprintf(stderr, "comando desconocido: %s\n", argv[1]);
    return 2;
}
