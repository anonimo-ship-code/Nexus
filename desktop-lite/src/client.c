/* SPDX-License-Identifier: CC0-1.0
 * Cliente Nexus Lite fase L4 (GUI) sobre L3: esta es la logica
 * k asta L3 bibia en tools/nexus_lite.c, movida a libreria para
 * k la CLI i la GUI FLTK compartan vault, sesiones i protocolo
 * sin duplicar nada. La salida ba por el sink de client.h (por
 * defecto stdout/stderr, como siempre) i la GUI puede dejar el
 * vault desbloqueado abierto para no pagar el KDF en cada poll.
 * CLI Nexus Lite fase L3 (vinculado) sobre L2b2: vault con KDF calibrado, identidad,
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
 *   nexus-lite link-request <dir> [nombre] [--qr]
 *   nexus-lite link-accept <dir> <respuesta-file|->
 *   nexus-lite approve-pairing <dir> <solicitud-file|-> [respuesta-file]
 *   nexus-lite devices <dir>
 *   nexus-lite revoke-device <dir> <clave-hex|nombre>
 *   nexus-lite renew-certificates <dir> [--force]
 *   nexus-lite sync-request <dir>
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
#include <stdarg.h>
#include <string.h>

#include "nexus_lite/card.h"
#include "nexus_lite/client.h"
#include "nexus_lite/devices.h"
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


/* ---- salida por sink (L4): CLI a stdout/stderr, GUI a ventana ---- */
static nl_client_sink_fn client_sink;
static void *client_sink_ctx;
static char client_password[256];
static int client_password_set;
static int client_session_open;
static char client_session_dir[512];

void nl_client_set_sink(nl_client_sink_fn fn, void *ctx)
{
    client_sink = fn;
    client_sink_ctx = ctx;
}

void nl_client_set_password(const char *password)
{
    nl_wipe(client_password, sizeof(client_password));
    client_password_set = 0;
    if (password != NULL && strlen(password) < sizeof(client_password)) {
        memcpy(client_password, password, strlen(password) + 1);
        client_password_set = 1;
    }
}

static void client_emit(const char *text, size_t len, int is_error)
{
    if (client_sink != NULL) {
        client_sink(client_sink_ctx, text, len, is_error);
    } else if (len > 0) {
        fwrite(text, 1, len, is_error ? stderr : stdout);
        fflush(is_error ? stderr : stdout);
    }
}

static int client_vprintf(int is_error, const char *fmt, va_list ap)
{
    /* Buffer fijo: el texto mas largo k se imprime de una vez es
     * una tarjeta o una solicitud de vinculacion (28 KiB). */
    static char buffer[32768];
    int n = vsnprintf(buffer, sizeof(buffer), fmt, ap);
    if (n < 0) return n;
    client_emit(buffer,
                (size_t)n < sizeof(buffer) ? (size_t)n
                                           : sizeof(buffer) - 1,
                is_error);
    return n;
}

static int nl_out_printf(const char *fmt, ...)
{
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = client_vprintf(0, fmt, ap);
    va_end(ap);
    return n;
}

static int nl_err_printf(const char *fmt, ...)
{
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = client_vprintf(1, fmt, ap);
    va_end(ap);
    return n;
}

static int nl_out_puts(const char *text)
{
    client_emit(text, strlen(text), 0);
    client_emit("\n", 1, 0);
    return 0;
}

static int nl_out_putchar(int c)
{
    char ch = (char)c;
    client_emit(&ch, 1, 0);
    return c;
}

static int nl_err_putchar(int c)
{
    char ch = (char)c;
    client_emit(&ch, 1, 1);
    return c;
}

static void nl_out_flush(void)
{
    if (client_sink == NULL) nl_out_flush();
}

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
        nl_out_putchar(digits[data[i] >> 4]);
        nl_out_putchar(digits[data[i] & 15]);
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
    nl_out_putchar('\n');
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
        nl_out_putchar('\n');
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
    nl_out_puts("guardado en el rele");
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
        nl_out_printf("%llu %lu ", (unsigned long long)seq, (unsigned long)len);
        print_hex(data, len);
        nl_out_putchar('\n');
        if (i < NL_MAX_DELETE_SEQS) seqs[i] = seq;
    }
    nl_out_flush();
    if (do_delete && page.count > 0) {
        int32_t deleted = 0;
        size_t count = page.count > NL_MAX_DELETE_SEQS
                           ? NL_MAX_DELETE_SEQS : page.count;
        if (nl_random_bytes(nonce, sizeof(nonce)) != 0) goto done;
        if (nl_relay_delete2(nl_net_call, NULL, &addr, tag, claim_seed,
                             seqs, count, nl_now_millis(), nonce,
                             &deleted) != NL_OK)
            goto done;
        nl_err_printf( "borrados %ld del buzon\n", (long)deleted);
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
/* Vinculado L3: certificado i tarjeta de cuenta si este aparato es
 * un ordenador vinculado, o el registro de dispositivos si es el
 * primario. Claves del vault como Messenger.kt: "linked" =
 * Wire(certificado, tarjeta v3), "devices" = Wire(epoca de
 * revocacion, Wire(dispositivos)), "pairingNonce" = nonce suelto. */
static int has_linked;
static nl_device_cert linked_cert;
static nl_account_card linked_card;
static nl_linked_device device_registry[NL_MAX_DEVICES - 1];
static size_t device_registry_count;
static int64_t revocation_epoch;


/* Con la GUI desbloqueada el vault se keda abierto entre
 * comandos (si no, cada poll pagaria el KDF calibrado); la CLI
 * no desbloquea nunca i cierra como siempre. */
static void client_close_vault(void)
{
    if (!client_session_open) nl_vault_close(&vault);
}

static const uint8_t *account_key_ptr(void)
{
    return has_linked ? linked_card.account_key
                      : identity.public_key;
}

static void account_id_str(char out[33])
{
    nl_contact_id(account_key_ptr(), out);
}

static int load_devices_state(void)
{
    static uint8_t raw[NL_VAULT_VALUE_MAX];
    size_t len = 0;
    has_linked = 0;
    device_registry_count = 0;
    revocation_epoch = 0;
    memset(&linked_cert, 0, sizeof(linked_cert));
    memset(&linked_card, 0, sizeof(linked_card));
    memset(device_registry, 0, sizeof(device_registry));
    if (nl_vault_get(&vault, "devices", raw, sizeof(raw), &len) == NL_OK) {
        nl_wire_field_view f[2];
        nl_wire_field_view entries[NL_MAX_DEVICES];
        size_t count = 0;
        size_t entry_count = 0;
        size_t i;
        if (nl_wire_split(raw, len, f, 2, NL_VAULT_VALUE_MAX,
                          &count) != NL_OK || count != 2 ||
            f[0].len != 8)
            return -1;
        revocation_epoch = nl_wire_to_long(f[0].data);
        if (f[1].len > 0 &&
            nl_wire_split(f[1].data, f[1].len, entries,
                          NL_MAX_DEVICES, 8192, &entry_count) != NL_OK)
            return -1;
        for (i = 0; i < entry_count &&
                    device_registry_count < NL_MAX_DEVICES - 1; i++) {
            if (nl_linked_device_parse(
                    &device_registry[device_registry_count],
                    entries[i].data, entries[i].len) != NL_OK)
                return -1;
            device_registry_count++;
        }
    }
    if (nl_vault_get(&vault, "linked", raw, sizeof(raw), &len) == NL_OK) {
        nl_wire_field_view f[2];
        size_t count = 0;
        if (nl_wire_split(raw, len, f, 2, NL_ACCOUNT_CARD_BYTES_MAX,
                          &count) != NL_OK || count != 2 ||
            nl_device_cert_parse(&linked_cert, f[0].data, f[0].len) !=
                NL_OK ||
            nl_account_card_parse(&linked_card, f[1].data, f[1].len,
                                  0, 0) != NL_OK)
            return -1;
        if (memcmp(linked_cert.device_key, identity.public_key, 32) != 0 ||
            memcmp(linked_cert.account_key, linked_card.account_key,
                   32) != 0)
            return -1;
        has_linked = 1;
    }
    nl_wipe(raw, sizeof(raw));
    return 0;
}

static int save_devices_registry(void)
{
    static uint8_t raw[NL_VAULT_VALUE_MAX];
    static uint8_t list[NL_VAULT_VALUE_MAX];
    static uint8_t one[8192];
    nl_wire_writer w;
    nl_wire_writer inner;
    size_t len = 0;
    size_t list_len = 0;
    size_t i;
    nl_wire_init(&inner, list, sizeof(list));
    for (i = 0; i < device_registry_count; i++) {
        size_t one_len = 0;
        if (nl_linked_device_serialize(&device_registry[i], one,
                                       sizeof(one), &one_len) != NL_OK)
            return -1;
        nl_wire_field(&inner, one, one_len);
    }
    if (nl_wire_finish(&inner, &list_len) != NL_OK) return -1;
    nl_wire_init(&w, raw, sizeof(raw));
    nl_wire_long(&w, revocation_epoch);
    nl_wire_field(&w, list, list_len);
    if (nl_wire_finish(&w, &len) != NL_OK) return -1;
    return nl_vault_put(&vault, "devices", raw, len) == NL_OK ? 0 : -1;
}

static int save_linked_state(void)
{
    static uint8_t raw[NL_VAULT_VALUE_MAX];
    static uint8_t cert_bytes[1024];
    static uint8_t card_bytes[NL_ACCOUNT_CARD_BYTES_MAX];
    size_t cert_len = 0;
    size_t card_len = 0;
    size_t len = 0;
    nl_wire_writer w;
    if (!has_linked)
        return nl_vault_delete(&vault, "linked") == NL_OK ? 0 : -1;
    if (nl_device_cert_serialize(&linked_cert, cert_bytes,
                                 sizeof(cert_bytes), &cert_len) != NL_OK ||
        nl_account_card_serialize(&linked_card, card_bytes,
                                  sizeof(card_bytes), &card_len) != NL_OK)
        return -1;
    nl_wire_init(&w, raw, sizeof(raw));
    nl_wire_field(&w, cert_bytes, cert_len);
    nl_wire_field(&w, card_bytes, card_len);
    if (nl_wire_finish(&w, &len) != NL_OK) return -1;
    return nl_vault_put(&vault, "linked", raw, len) == NL_OK ? 0 : -1;
}

static int read_password(const char *prompt, char *out, size_t cap)
{
    const char *env = getenv("NEXUS_LITE_PASSWORD");
    if (client_password_set) {
        if (strlen(client_password) >= cap) return -1;
        memcpy(out, client_password, strlen(client_password) + 1);
        return 0;
    }
    size_t len;
    if (env != NULL) {
        if (strlen(env) >= cap) return -1;
        memcpy(out, env, strlen(env) + 1);
        return 0;
    }
    client_emit(prompt, strlen(prompt), 1);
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
        nl_err_putchar('\n');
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
        nl_err_putchar('\n');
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
    if (client_session_open && !create &&
        strcmp(dir, client_session_dir) == 0)
        return 0; /* ya desbloqueado por la GUI, sin KDF otra vez */
    if (read_password(create ? "Contraseña nueva para el vault: "
                             : "Contraseña: ",
                      password, sizeof(password)) != 0)
        return -1;
    if (create && getenv("NEXUS_LITE_PASSWORD") == NULL &&
        !client_password_set) {
        static char again[256];
        if (read_password("Otra vez: ", again, sizeof(again)) != 0 ||
            strcmp(password, again) != 0) {
            nl_wipe(password, sizeof(password));
            nl_wipe(again, sizeof(again));
            nl_err_printf( "las contraseñas no coinciden\n");
            return -1;
        }
        nl_wipe(again, sizeof(again));
    }
    if (create && strlen(password) < 12) {
        /* KDF calibrado con suelo: la contraseña larga compensa. */
        nl_err_printf( "contraseña demasiado corta: minimo 12\n");
        nl_wipe(password, sizeof(password));
        return -1;
    }
    rc = nl_vault_open(&vault, dir, (const uint8_t *)password,
                       strlen(password), create, 0) == NL_OK ? 0 : -1;
    nl_wipe(password, sizeof(password));
    if (rc != 0) nl_err_printf( "no se pudo abrir el vault\n");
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
    return load_identity_settings() == 0 &&
                   load_devices_state() == 0 &&
                   load_prekeys(now) == 0
               ? 0
               : -1;
}

static int my_card(nl_card *card, int64_t now)
{
    static uint8_t hash_input[NL_VAULT_VALUE_MAX];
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
    /* Mismo hash de contenido k Messenger.myCard: el registro de
     * dispositivos i la epoca de revocacion entran en el hash, asi
     * vincular o revocar sube la generacion de la v2 i la v3 a la
     * bez (comparten contador anti-rollback). Sin registro es el
     * mismo hash de L2b1, con la lista vacia. */
    {
        static uint8_t registry_bytes[NL_VAULT_VALUE_MAX];
        static uint8_t one_device[8192];
        nl_wire_writer rw;
        size_t registry_len = 0;
        size_t di;
        nl_wire_init(&rw, registry_bytes, sizeof(registry_bytes));
        if (!has_linked) {
            for (di = 0; di < device_registry_count; di++) {
                size_t one_len = 0;
                if (nl_linked_device_serialize(&device_registry[di],
                                               one_device,
                                               sizeof(one_device),
                                               &one_len) != NL_OK)
                    return -1;
                nl_wire_field(&rw, one_device, one_len);
            }
        }
        if (nl_wire_finish(&rw, &registry_len) != NL_OK) return -1;
        nl_wire_init(&w, hash_input, sizeof(hash_input));
        nl_wire_text(&w, settings_alias);
        nl_wire_field(&w, bundle_bytes, bundle_len);
        nl_wire_field(&w, address_bytes, address_len);
        nl_wire_long(&w, has_linked ? linked_card.revocation_epoch
                                    : revocation_epoch);
        nl_wire_field(&w, registry_bytes, registry_len);
        nl_wipe(registry_bytes, sizeof(registry_bytes));
    }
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


/* Direcciones relay: propias tal cual ban en la tarjeta. */
static size_t my_relay_addresses(char out[8][NL_ADDRESS_MAX + 8],
                                 const char *ptrs[8])
{
    size_t i;
    for (i = 0; i < settings_relay_count && i < 8; i++) {
        snprintf(out[i], NL_ADDRESS_MAX + 8, "relay:%s",
                 settings_relays[i]);
        ptrs[i] = out[i];
    }
    return settings_relay_count < 8 ? settings_relay_count : 8;
}

/* Tarjeta de cuenta v3 de mi cuenta: si soi vinculado, la k me dio
 * el primario (yo no firmo tarjetas de cuenta); si soi el primario,
 * la firmo ahora con mi registro, como Messenger.myAccountCard. */
static int my_account_card(nl_account_card *card, int64_t now)
{
    static nl_card primary_card;
    nl_linked_device devices[NL_MAX_DEVICES];
    size_t count = 0;
    size_t i;
    if (has_linked) {
        *card = linked_card;
        return 0;
    }
    if (my_card(&primary_card, now) != 0) return -1;
    memset(devices, 0, sizeof(devices));
    devices[0].has_cert = 1;
    if (nl_device_cert_issue(&devices[0].cert, &identity,
                             identity.public_key, identity.id,
                             "Principal Lite", "Lite",
                             &primary_card.bundle, now,
                             revocation_epoch) != NL_OK)
        return -1;
    devices[0].bundle = primary_card.bundle;
    devices[0].address_count = primary_card.address_count;
    for (i = 0; i < primary_card.address_count; i++)
        memcpy(devices[0].addresses[i], primary_card.addresses[i],
               sizeof(devices[0].addresses[i]));
    count = 1;
    for (i = 0; i < device_registry_count &&
                count < NL_MAX_DEVICES; i++) {
        const nl_device_cert *cert = &device_registry[i].cert;
        if (!device_registry[i].has_cert ||
            memcmp(cert->device_key, identity.public_key, 32) == 0 ||
            !nl_device_cert_valid_at(cert, now) ||
            cert->revocation_epoch != revocation_epoch)
            continue;
        devices[count++] = device_registry[i];
    }
    return nl_account_card_issue(card, &identity, settings_alias,
                                 devices, count,
                                 primary_card.issued_at,
                                 primary_card.expires_at,
                                 primary_card.generation,
                                 revocation_epoch) == NL_OK
               ? 0
               : -1;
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
        nl_err_printf( "ya hay una identidad en ese vault\n");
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
        nl_out_printf("identidad creada: %s\n%s\n", id, fingerprint);
        nl_out_printf("kdf: %lu iteraciones\n", (unsigned long)vault.iterations);
    }
    rc = 0;
done:
    client_close_vault();
    nl_wipe(&identity, sizeof(identity));
    return rc;
}

static int cmd_card(int argc, char **argv)
{
    static nl_card card;
    static nl_account_card account;
    static char text[NL_ACCOUNT_CARD_TEXT_MAX];
    int qr = 0;
    int account_wanted = 0;
    int i;
    int rc = 1;
    if (argc < 3) return 2;
    for (i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--qr") == 0) qr = 1;
        else if (strcmp(argv[i], "--account") == 0) account_wanted = 1;
        else return 2;
    }
    if (open_vault(argv[2], 0) != 0) return 1;
    if (load_state(nl_now_millis()) == 0) {
        if (account_wanted) {
            /* v3 de la cuenta: el vinculado enseña la del primario,
             * el primario la firma con su registro. */
            if (my_account_card(&account, nl_now_millis()) == 0 &&
                nl_account_card_to_text(&account, qr, text,
                                        sizeof(text)) == NL_OK) {
                nl_out_puts(text);
                rc = 0;
            }
        } else if (my_card(&card, nl_now_millis()) == 0 &&
                   nl_card_to_text(&card, qr, text,
                                   sizeof(text)) == NL_OK) {
            nl_out_puts(text);
            rc = 0;
        }
    }
    client_close_vault();
    nl_wipe(&identity, sizeof(identity));
    return rc;
}

static int cmd_whoami(int argc, char **argv)
{
    char id[33];
    char account_id[33];
    char fingerprint[72];
    int rc = 1;
    if (argc < 3) return 2;
    if (open_vault(argv[2], 0) != 0) return 1;
    if (load_identity_settings() == 0 && load_devices_state() == 0) {
        nl_contact_id(identity.public_key, id);
        account_id_str(account_id);
        nl_fingerprint(identity.public_key, fingerprint);
        nl_out_printf("%s %s\n%s\n", settings_alias, id, fingerprint);
        if (has_linked) {
            nl_out_printf("vinculado a la cuenta %s (%s) como \"%s\", "
                   "certificado asta %lld, epoca de revocacion %lld\n",
                   linked_card.alias, account_id, linked_cert.name,
                   (long long)linked_cert.expires_at,
                   (long long)linked_card.revocation_epoch);
        } else if (device_registry_count > 0) {
            nl_out_printf("primario con %lu dispositivos vinculados, epoca "
                   "de revocacion %lld\n",
                   (unsigned long)device_registry_count,
                   (long long)revocation_epoch);
        }
        rc = 0;
    }
    client_close_vault();
    nl_wipe(&identity, sizeof(identity));
    return rc;
}


/* Vista v2 del primario de una tarjeta v3, como
 * AccountCard.primaryContactCard: sin firma v2 propia, la
 * autenticacion biene de la v3 verificada. Al serializarla para el
 * vault el campo de firma ba vacio, igual k Contact.toBytes. */
static void primary_view_card(const nl_account_card *account,
                              nl_card *card)
{
    const nl_linked_device *primary = nl_account_card_primary(account);
    size_t i;
    memset(card, 0, sizeof(*card));
    memcpy(card->alias, account->alias, sizeof(card->alias));
    if (primary != NULL) {
        card->bundle = primary->bundle;
        card->address_count = primary->address_count;
        for (i = 0; i < primary->address_count; i++)
            memcpy(card->addresses[i], primary->addresses[i],
                   sizeof(card->addresses[i]));
    }
    card->version = 2;
    card->issued_at = account->issued_at;
    card->expires_at = account->expires_at;
    card->generation = account->generation;
}

static int primary_view_serialize(const nl_account_card *account,
                                  uint8_t *out, size_t cap,
                                  size_t *out_len)
{
    static nl_card view;
    static uint8_t bundle_bytes[2048];
    static uint8_t address_bytes[NL_MAX_ADDRESSES * (NL_ADDRESS_MAX + 4)];
    size_t bundle_len = 0;
    size_t address_len = 0;
    size_t i;
    nl_wire_writer w;
    primary_view_card(account, &view);
    if (nl_bundle_serialize(&view.bundle, bundle_bytes,
                            sizeof(bundle_bytes), &bundle_len) != NL_OK)
        return -1;
    nl_wire_init(&w, address_bytes, sizeof(address_bytes));
    for (i = 0; i < view.address_count; i++)
        nl_wire_text(&w, view.addresses[i]);
    if (nl_wire_finish(&w, &address_len) != NL_OK) return -1;
    nl_wire_init(&w, out, cap);
    nl_wire_byte(&w, 2);
    nl_wire_text(&w, view.alias);
    nl_wire_field(&w, bundle_bytes, bundle_len);
    nl_wire_field(&w, address_bytes, address_len);
    nl_wire_long(&w, view.issued_at);
    nl_wire_long(&w, view.expires_at);
    nl_wire_long(&w, view.generation);
    nl_wire_field(&w, NULL, 0); /* sin firma v2, como Kotlin */
    return nl_wire_finish(&w, out_len) == NL_OK ? 0 : -1;
}

/* Guarda un contacto en el formato de Contact.toBytes: 4 campos, o
 * 5 con la tarjeta de cuenta v3 al final. */
static int save_contact_record(const char *alias, const char *id,
                               const nl_card *card,
                               const nl_account_card *account,
                               int verified, int via_group)
{
    static uint8_t raw[NL_VAULT_VALUE_MAX];
    static uint8_t card_bytes[NL_CARD_BYTES_MAX];
    static uint8_t account_bytes[NL_ACCOUNT_CARD_BYTES_MAX];
    size_t card_len = 0;
    size_t account_len = 0;
    size_t len = 0;
    char contact_name[64];
    char key_name[64];
    nl_wire_writer w;
    int64_t generation = account != NULL ? account->generation
                                         : card->generation;
    if (account != NULL) {
        if (primary_view_serialize(account, card_bytes,
                                   sizeof(card_bytes), &card_len) != 0 ||
            nl_account_card_serialize(account, account_bytes,
                                      sizeof(account_bytes),
                                      &account_len) != NL_OK)
            return -1;
    } else if (nl_card_serialize(card, card_bytes, sizeof(card_bytes),
                                 &card_len) != NL_OK) {
        return -1;
    }
    nl_wire_init(&w, raw, sizeof(raw));
    nl_wire_text(&w, alias);
    nl_wire_field(&w, card_bytes, card_len);
    nl_wire_byte(&w, (uint8_t)(verified ? 1 : 0));
    nl_wire_byte(&w, (uint8_t)(via_group ? 1 : 0));
    if (account != NULL) nl_wire_field(&w, account_bytes, account_len);
    if (nl_wire_finish(&w, &len) != NL_OK) return -1;
    snprintf(contact_name, sizeof(contact_name), "contact/%s", id);
    nl_vault_batch_begin(&vault);
    if (nl_vault_put(&vault, contact_name, raw, len) != NL_OK) {
        nl_vault_batch_end(&vault);
        return -1;
    }
    if (generation > 0) {
        uint8_t gen[8];
        int64_t highest = 0;
        size_t value_len = 0;
        snprintf(key_name, sizeof(key_name), "cardGen/%s", id);
        if (nl_vault_get(&vault, key_name, raw, sizeof(raw),
                         &value_len) == NL_OK && value_len == 8)
            highest = nl_wire_to_long(raw);
        if (generation > highest) {
            nl_wire_long_bytes(generation, gen);
            nl_vault_put(&vault, key_name, gen, sizeof(gen));
        }
    }
    return nl_vault_batch_end(&vault) == NL_OK ? 0 : -1;
}

/* Lee el contacto guardado de un id si existe: verificado, viaGroup
 * i su tarjeta de cuenta si la ay. Devuelve 1 si existia. */
static int read_saved_contact(const char *id, int *verified,
                              int *via_group,
                              nl_account_card *account,
                              int *has_account)
{
    static uint8_t raw[NL_VAULT_VALUE_MAX];
    char contact_name[64];
    size_t len = 0;
    nl_wire_field_view f[5];
    size_t count = 0;
    *verified = 0;
    *via_group = 0;
    *has_account = 0;
    snprintf(contact_name, sizeof(contact_name), "contact/%s", id);
    if (nl_vault_get(&vault, contact_name, raw, sizeof(raw), &len) !=
            NL_OK ||
        nl_wire_split(raw, len, f, 5, NL_ACCOUNT_CARD_BYTES_MAX,
                      &count) != NL_OK || count < 4)
        return 0;
    if (f[2].len == 1) *verified = f[2].data[0] == 1;
    if (f[3].len == 1) *via_group = f[3].data[0] == 1;
    if (count > 4 && f[4].len > 0 && account != NULL &&
        nl_account_card_parse(account, f[4].data, f[4].len, 0, 0) ==
            NL_OK)
        *has_account = 1;
    return 1;
}

static int64_t highest_generation_seen(const char *id)
{
    uint8_t raw[8];
    char key_name[64];
    size_t len = 0;
    snprintf(key_name, sizeof(key_name), "cardGen/%s", id);
    if (nl_vault_get(&vault, key_name, raw, sizeof(raw), &len) ==
            NL_OK && len == 8)
        return nl_wire_to_long(raw);
    return 0;
}

/* Prototipos de lo de mas abajo: add-contact ya usa sesiones,
 * outbox i SYNC para avisar a mis otros aparatos, i sin esto el
 * compilador se keja de declaraciones implicitas con -Werror. */
static void wipe_all_sessions(void);
static void wipe_outbox(void);
static int load_contacts(void);
static int load_sessions(int64_t now);
static int load_outbox(int64_t now);
static int flush_outbox(int64_t now);
static size_t own_other_devices(int64_t now,
                                nl_linked_device out[NL_MAX_DEVICES]);
static int emit_sync_event(uint8_t type, const uint8_t *body,
                           size_t body_len, int64_t now);

static int add_contact_text(const char *dir, const char *text_in,
                            int allow_private)
{
    static char text[NL_ACCOUNT_CARD_TEXT_MAX];
    static nl_card card;
    static nl_account_card account;
    int rc = 1;
    int64_t now = nl_now_millis();
    char id[33];
    size_t i;
    int is_account;
    if (text_in == NULL || strlen(text_in) >= sizeof(text)) return 1;
    memcpy(text, text_in, strlen(text_in) + 1);
    is_account = nl_account_card_is_text(text);
    if (is_account) {
        if (nl_account_card_from_text(&account, text, now) != NL_OK) {
            nl_err_printf( "tarjeta v3 no valida o con un "
                            "certificado caducado\n");
            return 1;
        }
        primary_view_card(&account, &card);
        for (i = 0; i < account.device_count; i++) {
            size_t j;
            for (j = 0; j < account.devices[i].address_count; j++) {
                if (nl_address_private(account.devices[i].addresses[j]) &&
                    !allow_private) {
                    nl_err_printf( "la tarjeta trae direcciones "
                                    "privadas; repite con "
                                    "--allow-private si te fias\n");
                    return 1;
                }
            }
        }
    } else {
        if (nl_card_from_text(&card, text) != NL_OK) {
            nl_err_printf( "tarjeta no valida\n");
            return 1;
        }
        for (i = 0; i < card.address_count; i++) {
            if (nl_address_private(card.addresses[i]) && !allow_private) {
                nl_err_printf( "la tarjeta trae direcciones "
                                "privadas; repite con --allow-private "
                                "si te fias\n");
                return 1;
            }
        }
    }
    if (open_vault(dir, 0) != 0) return 1;
    if (load_identity_settings() != 0 || load_devices_state() != 0)
        goto done;
    nl_contact_id(is_account ? account.account_key
                             : card.bundle.identity_key, id);
    {
        char own_id[33];
        account_id_str(own_id);
        if (strcmp(id, own_id) == 0) {
            nl_err_printf( "esa tarjeta es la de tu cuenta\n");
            goto done;
        }
    }
    {
        int verified = 0;
        int via_group = 0;
        int had_account = 0;
        static nl_account_card old_account;
        int existed = read_saved_contact(id, &verified, &via_group,
                                         &old_account, &had_account);
        int64_t highest = highest_generation_seen(id);
        int64_t generation = is_account ? account.generation
                                        : card.generation;
        if (!is_account && card.version < 2 && highest > 0) {
            nl_err_printf( "una tarjeta v1 no sustituye a una v2\n");
            goto done;
        }
        if (generation < highest) {
            nl_err_printf( "generacion vieja: posible rollback\n");
            goto done;
        }
        if (is_account && had_account &&
            account.revocation_epoch < old_account.revocation_epoch) {
            nl_err_printf( "epoca de revocacion vieja: posible "
                            "rollback\n");
            goto done;
        }
        if (card.version >= 2) {
            if (!nl_bundle_usable_at(&card.bundle, now)) {
                nl_err_printf( "prekeys caducadas: pide una tarjeta "
                                "fresca\n");
                goto done;
            }
            if (card.expires_at <= now) {
                nl_err_printf( "tarjeta caducada\n");
                goto done;
            }
            if (card.issued_at > now + 24LL * 3600 * 1000) {
                nl_err_printf( "tarjeta fechada en el futuro\n");
                goto done;
            }
        }
        /* Si ya existia i la tarjeta cambio, el verificado se cae,
         * como en Messenger: ay k volver a mirar la huella. */
        if (existed && verified &&
            ((is_account && (!had_account ||
                             old_account.device_count !=
                                 account.device_count ||
                             strcmp(old_account.alias,
                                    account.alias) != 0)) ||
             (!is_account && had_account)))
            verified = 0;
        if (save_contact_record(card.alias, id, &card,
                                is_account ? &account : NULL,
                                verified, via_group) != 0)
            goto done;
    }
    /* El contacto nuebo viaja a mis otros aparatos por SYNC, como
     * Messenger.addContact. Si no ay otros aparatos no cuesta. */
    if (load_prekeys(now) == 0 && load_contacts() == 0 &&
        load_sessions(now) == 0 && load_outbox(now) == 0) {
        nl_linked_device own[NL_MAX_DEVICES];
        if (own_other_devices(now, own) > 0) {
            static uint8_t body[NL_ACCOUNT_CARD_BYTES_MAX + 64];
            static uint8_t card_bytes[NL_ACCOUNT_CARD_BYTES_MAX];
            size_t card_len = 0;
            size_t body_len = 0;
            uint8_t kind = 0;
            nl_wire_writer w;
            if (is_account) {
                kind = 3;
                nl_account_card_serialize(&account, card_bytes,
                                          sizeof(card_bytes),
                                          &card_len);
            } else if (card.version >= 2) {
                kind = 2;
                nl_card_serialize(&card, card_bytes,
                                  sizeof(card_bytes), &card_len);
            }
            if (kind != 0) {
                nl_wire_init(&w, body, sizeof(body));
                nl_wire_byte(&w, kind);
                nl_wire_field(&w, card_bytes, card_len);
                nl_wire_byte(&w, 0);
                nl_wire_byte(&w, 0);
                if (nl_wire_finish(&w, &body_len) == NL_OK) {
                    emit_sync_event(1, body, body_len, now);
                    flush_outbox(now);
                }
            }
        }
        wipe_all_sessions();
        wipe_outbox();
    }
    {
        char fingerprint[72];
        nl_fingerprint(is_account ? account.account_key
                                  : card.bundle.identity_key,
                       fingerprint);
        nl_out_printf("contacto guardado: %s %s\n%s\n", card.alias, id,
               fingerprint);
        if (is_account)
            nl_out_printf("cuenta con %lu dispositivos, epoca de "
                   "revocacion %lld\n",
                   (unsigned long)account.device_count,
                   (long long)account.revocation_epoch);
    }
    rc = 0;
done:
    client_close_vault();
    nl_wipe(&identity, sizeof(identity));
    return rc;
}


static int cmd_add_contact(int argc, char **argv)
{
    static char text[NL_ACCOUNT_CARD_TEXT_MAX];
    FILE *f;
    size_t len;
    if (argc < 4) return 2;
    f = strcmp(argv[3], "-") == 0 ? stdin : fopen(argv[3], "rb");
    if (f == NULL) return 1;
    len = fread(text, 1, sizeof(text) - 1, f);
    if (f != stdin) fclose(f);
    text[len] = '\0';
    return add_contact_text(argv[2], text,
                            argc > 4 &&
                                strcmp(argv[4], "--allow-private") == 0);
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
        static uint8_t raw[NL_VAULT_VALUE_MAX];
        size_t len = 0;
        nl_wire_field_view f[5];
        size_t count = 0;
        static nl_card card;
        static nl_account_card account;
        int has_account = 0;
        char id[33];
        char fingerprint[72];
        size_t j;
        if (strncmp(name, "contact/", 8) != 0) continue;
        if (nl_vault_get(&vault, name, raw, sizeof(raw), &len) != NL_OK ||
            nl_wire_split(raw, len, f, 5, NL_ACCOUNT_CARD_BYTES_MAX,
                          &count) != NL_OK || count < 4) {
            nl_out_printf("%s (no se pudo leer)\n", name + 8);
            continue;
        }
        if (count > 4 && f[4].len > 0) {
            if (nl_account_card_parse(&account, f[4].data, f[4].len,
                                      0, 0) != NL_OK) {
                nl_out_printf("%s (tarjeta v3 no valida)\n", name + 8);
                continue;
            }
            has_account = 1;
            primary_view_card(&account, &card);
        } else if (nl_card_parse(&card, f[1].data, f[1].len) != NL_OK) {
            nl_out_printf("%s (no se pudo leer)\n", name + 8);
            continue;
        }
        nl_contact_id(card.bundle.identity_key, id);
        nl_fingerprint(card.bundle.identity_key, fingerprint);
        nl_out_printf("%s %s%s\n  %s\n", card.alias, id,
               f[2].len == 1 && f[2].data[0] == 1 ? " verificado" : "",
               fingerprint);
        for (j = 0; j < card.address_count; j++)
            nl_out_printf("  %s\n", card.addresses[j]);
        if (has_account) {
            for (j = 0; j < account.device_count; j++) {
                const nl_linked_device *device = &account.devices[j];
                nl_out_printf("  dispositivo: %s%s, certificado asta %lld\n",
                       device->has_cert ? device->cert.name
                                        : "Móvil principal",
                       memcmp(device->bundle.identity_key,
                              account.account_key, 32) == 0
                           ? " (principal)"
                           : "",
                       device->has_cert
                           ? (long long)device->cert.expires_at
                           : 0LL);
            }
        }
    }
    client_close_vault();
    return rc;
}

/* ---- send/poll con sesiones (fase L2b2) ---------------------------- */
/* Todo fijo i sin malloc, como el resto: 32 contactos escaneados, 16
 * sesiones vivas i 8 items de outbox como mucho en la CLI. Si el
 * vault trae mas sesiones de las k caben aki se dice claro i no se
 * toca nada, k truncar en silencio dejaria mensajes sin buzon. */
#define CLI_MAX_CONTACTS 32u
#define CLI_MAX_SESSIONS 24u
#define CLI_MAX_OUTBOX_ITEMS 16u
#define CLI_TEXT_MAX_BYTES 4000u
#define CLI_PLAIN_MAX_BYTES (32768u + 1u) /* SYNC troceado de Android llega a 24 KiB */
#define CLI_PACKET_MAX_BYTES 32768u
#define CLI_FRAME_MAX_BYTES 32768u
#define CLI_REKEY_MAX_BYTES 4096u
#define CLI_DAY_MILLIS (24LL * 3600 * 1000)
#define CLI_OUTBOX_TTL_MILLIS (7LL * CLI_DAY_MILLIS)
#define CLI_SESSION_MAX_AGE_MILLIS (14LL * CLI_DAY_MILLIS)
#define CLI_RELAY_TTL_SECONDS (7 * 24 * 3600)

typedef struct {
    char id[33];
    char alias[NL_ALIAS_MAX + 1];
    nl_card card; /* vista del primario si ay tarjeta v3 */
    int has_account;
    nl_account_card account;
} cli_contact;

typedef struct {
    int used;
    char contact_id[33];
    char hex[33];
    uint8_t device_key[NL_ED25519_PUBLIC_BYTES];
    uint8_t init[NL_INITIATION_MAX];
    size_t init_len; /* 0 = sesion establecida, ya no va INIT delante */
    char addresses[NL_MAX_ADDRESSES][NL_ADDRESS_MAX + 1];
    size_t address_count; /* direcciones del aparato destino */
    nl_session session;
} cli_session_entry;

/* Outbox propio de Lite, OJO: no es el outbox de Messenger.kt.
 * Clave "outbox" = Wire de items; cada item es
 *   Wire(contactId, sessionHex, frame, wireIdHex,
 *        byte awaitReceipt, byte transportState, long expires,
 *        deviceKeyHex, direccionesSeparadasPorSaltoDeLinea)
 * con los textos en utf8/hex como se ven, el frame tal cual sale
 * por el cable (byte 1 INIT o byte 2 DATA delante) i expires en
 * milisegundos. Los dos ultimos campos los añadio L3 para saber a
 * k aparato i a k direcciones va cada copia del fan-out; al
 * cargar se acepta tambien el item viejo de 7 campos de L2b2,
 * pero no uno de 8 ni de mas de 9, k eso ya no lo escribimos
 * nosotros. Maximo 16 items i el valor entero tiene k caber en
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
    uint8_t device_key[NL_ED25519_PUBLIC_BYTES];
    char addresses[NL_MAX_ADDRESSES][NL_ADDRESS_MAX + 1];
    size_t address_count;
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

/* El outbox se limpia desde add-contact, k va antes de k se
 * declare la variable, asi k se limpia por aki i listo. */
static void wipe_outbox(void)
{
    nl_wipe(cli_outbox, sizeof(cli_outbox));
}

static int load_contacts(void)
{
    size_t i;
    size_t scanned = 0;
    cli_contact_count = 0;
    for (i = 0; i < nl_vault_count(&vault); i++) {
        const char *name = nl_vault_name_at(&vault, i);
        static uint8_t raw[NL_VAULT_VALUE_MAX];
        size_t len = 0;
        nl_wire_field_view f[5];
        size_t count = 0;
        cli_contact *contact;
        if (name == NULL || strncmp(name, "contact/", 8) != 0) continue;
        scanned++;
        if (scanned > CLI_MAX_CONTACTS) {
            nl_err_printf( "demasiados contactos para Lite: maximo %u\n",
                    CLI_MAX_CONTACTS);
            return -1;
        }
        if (nl_vault_get(&vault, name, raw, sizeof(raw), &len) != NL_OK ||
            nl_wire_split(raw, len, f, 5, NL_ACCOUNT_CARD_BYTES_MAX,
                          &count) != NL_OK || count < 4) {
            nl_err_printf( "contacto %s no se pudo leer, se salta\n",
                    name + 8);
            continue;
        }
        contact = &cli_contacts[cli_contact_count];
        memset(contact, 0, sizeof(*contact));
        if (count > 4 && f[4].len > 0) {
            /* Tarjeta de cuenta v3: al cargar no se exige k los
             * certificados sigan vivos, como Contact.fromBytes. */
            if (nl_account_card_parse(&contact->account, f[4].data,
                                      f[4].len, 0, 0) != NL_OK) {
                nl_err_printf( "tarjeta v3 de %s no valida, se "
                                "salta\n", name + 8);
                continue;
            }
            contact->has_account = 1;
            primary_view_card(&contact->account, &contact->card);
        } else if (nl_card_parse(&contact->card, f[1].data,
                                 f[1].len) != NL_OK) {
            nl_err_printf( "tarjeta de %s no valida, se salta\n",
                    name + 8);
            continue;
        }
        nl_contact_id(contact->card.bundle.identity_key, contact->id);
        if (strcmp(name + 8, contact->id) != 0) {
            nl_err_printf( "contacto %s no cuadra con su tarjeta, "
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
            nl_err_printf( "sesion %s no se pudo leer, se deja "
                            "en el vault sin tocar\n", names[i] + 8);
            continue;
        }
        if (nl_session_restore(&scratch.session, f[1].data,
                               f[1].len) != NL_OK) {
            nl_err_printf( "sesion %s no se pudo restaurar, se deja "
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
            nl_err_printf( "no se pudieron borrar las sesiones "
                            "caducadas del vault\n");
            return -1;
        }
    }
    if (too_many) {
        nl_err_printf( "demasiadas sesiones vivas para Lite: "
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
    /* Direcciones: 8 de 128 i 7 saltos de linea entre ellas, 1031
     * como mucho. Antes aki ponia 512 i la cuenta se kedaba corta
     * con muchas direcciones largas: el techo sigue siendo el
     * mismo, solo k ahora se cuenta bien antes de sellar. */
    size_t inner = (4 + 32) + (4 + 32) + (4 + frame_len) + (4 + 32) +
                   (4 + 1) + (4 + 1) + (4 + 8) + (4 + 64) + (4 + 1031);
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
    /* Frame entero mas el resto de campos del item, con las
     * direcciones a tope incluidas, k si no el writer se kedaba
     * sin sitio justo en el caso grande. */
    static uint8_t item_raw[CLI_FRAME_MAX_BYTES + 1400];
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
        {
            char device_hex[65];
            static char joined[NL_MAX_ADDRESSES * (NL_ADDRESS_MAX + 1)];
            size_t at = 0;
            size_t j;
            hex_encode(cli_outbox[i].device_key, 32, device_hex);
            joined[0] = '\0';
            for (j = 0; j < cli_outbox[i].address_count; j++) {
                size_t addr_len = strlen(cli_outbox[i].addresses[j]);
                if (at > 0) joined[at++] = '\n';
                memcpy(joined + at, cli_outbox[i].addresses[j],
                       addr_len);
                at += addr_len;
                joined[at] = '\0';
            }
            nl_wire_text(&inner, device_hex);
            nl_wire_text(&inner, joined);
        }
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
        nl_err_printf( "el outbox del vault no es el de Lite o no "
                        "cabe: no lo toco\n");
        return -1;
    }
    for (i = 0; i < count; i++) {
        nl_wire_field_view f[9];
        size_t fields = 0;
        cli_outbox_item *item = &cli_outbox[cli_outbox_count];
        /* OJO con el numero de campos: save_outbox escribe 9
         * desde L3 (los 7 de siempre mas aparato i direcciones)
         * i aki se kedo el maximo en 7, asi k Lite rechazaba su
         * propio outbox al recargarlo i el poll de alice petaba
         * en el interop. Se aceptan 7 (vault de L2b2) o 9 (L3),
         * ni 8 ni mas de 9: eso no lo escribimos nosotros. */
        if (nl_wire_split(items[i].data, items[i].len, f, 9,
                          CLI_FRAME_MAX_BYTES, &fields) != NL_OK ||
            (fields != 7 && fields != 9) ||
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
            nl_err_printf( "el outbox del vault no es el de Lite "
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
        if (fields == 9) {
            /* Los campos de L3 tambien se validan enteros, no se
             * salta en silencio lo k no cuadre: si el aparato no
             * es hex de 64 o las direcciones no son 8 como mucho
             * de 128 sin lineas vacias, esto no es nuestro outbox
             * i se para sin tocar la clave, como con el resto. */
            char device_hex[65];
            const char *cursor = (const char *)f[8].data;
            const char *end = cursor + f[8].len;
            int bad = 0;
            if (field_to_text(device_hex, sizeof(device_hex),
                              f[7]) != 0 ||
                !is_hex_text(device_hex, 64) ||
                parse_hex(device_hex, item->device_key, 32) != 0)
                bad = 1;
            if (f[8].len > 1031 ||
                (f[8].len > 0 &&
                 (memchr(f[8].data, '\0', f[8].len) != NULL ||
                  memchr(f[8].data, '\r', f[8].len) != NULL ||
                  f[8].data[f[8].len - 1] == '\n')))
                bad = 1;
            while (!bad && cursor < end) {
                const char *nl = memchr(cursor, '\n',
                                        (size_t)(end - cursor));
                size_t line = nl == NULL ? (size_t)(end - cursor)
                                         : (size_t)(nl - cursor);
                if (line == 0 || line > NL_ADDRESS_MAX ||
                    item->address_count >= NL_MAX_ADDRESSES) {
                    bad = 1;
                    break;
                }
                memcpy(item->addresses[item->address_count],
                       cursor, line);
                item->addresses[item->address_count][line] = '\0';
                item->address_count++;
                cursor = nl == NULL ? end : nl + 1;
            }
            if (bad) {
                nl_err_printf( "el outbox del vault no es el de "
                                "Lite (igual es el de Messenger): "
                                "no lo toco\n");
                cli_outbox_count = 0;
                memset(cli_outbox, 0, sizeof(cli_outbox));
                return -1;
            }
        }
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
                          int64_t expires,
                          const uint8_t device_key[32],
                          char addresses[][NL_ADDRESS_MAX + 1],
                          size_t address_count)
{
    cli_outbox_item *item;
    if (cli_outbox_count >= CLI_MAX_OUTBOX_ITEMS ||
        frame_len == 0 || frame_len > CLI_FRAME_MAX_BYTES ||
        outbox_wire_len() + outbox_item_wire_len(frame_len) >
            NL_VAULT_VALUE_MAX) {
        nl_err_printf( "outbox lleno: maximo %u items i %u KiB en "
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
    if (device_key != NULL)
        memcpy(item->device_key, device_key, 32);
    if (addresses != NULL) {
        size_t j;
        item->address_count =
            address_count < NL_MAX_ADDRESSES ? address_count
                                             : NL_MAX_ADDRESSES;
        for (j = 0; j < item->address_count; j++)
            memcpy(item->addresses[j], addresses[j],
                   sizeof(item->addresses[j]));
    }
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
        nl_err_printf( "no se pudo sellar el mensaje\n");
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
            nl_err_printf( "el frame INIT no cabe en Lite\n");
            return -1;
        }
        frame_len = 1 + inner_len;
    } else {
        if (packet_len + 1 > sizeof(frame)) {
            nl_err_printf( "el frame no cabe en Lite\n");
            return -1;
        }
        frame[0] = 2;
        memcpy(frame + 1, packet, packet_len);
        frame_len = 1 + packet_len;
    }
    hex_encode(msg_id, sizeof(msg_id), wire_id_out);
    return enqueue_outbox(entry->contact_id, entry->hex, frame,
                          frame_len, wire_id_out, await_receipt,
                          now + CLI_OUTBOX_TTL_MILLIS, entry->device_key,
                          entry->addresses, entry->address_count);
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
static int deposit_frame(char addresses[][NL_ADDRESS_MAX + 1],
                         size_t address_count,
                         const uint8_t tag[NL_TAG_BYTES],
                         const uint8_t *frame, size_t frame_len,
                         int32_t ttl_seconds)
{
    size_t i;
    for (i = 0; i < address_count; i++) {
        nl_relay_addr addr;
        if (strncmp(addresses[i], "relay:", 6) != 0)
            continue;
        if (nl_relay_parse_addr(addresses[i], &addr) != NL_OK)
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
    uint8_t tag[NL_TAG_BYTES];
    int64_t ttl;
    static char fallback[NL_MAX_ADDRESSES][NL_ADDRESS_MAX + 1];
    size_t fallback_count = 0;
    char (*addresses)[NL_ADDRESS_MAX + 1] = item->addresses;
    size_t address_count = item->address_count;
    if (address_count == 0) {
        /* Item viejo de L2b2 sin destino por aparato: se usa la
         * tarjeta del contacto como antes. */
        cli_contact *contact = find_contact_id(item->contact_id);
        size_t i;
        if (contact == NULL) return 0;
        for (i = 0; i < contact->card.address_count; i++) {
            memcpy(fallback[fallback_count],
                   contact->card.addresses[i],
                   sizeof(fallback[fallback_count]));
            fallback_count++;
        }
        addresses = fallback;
        address_count = fallback_count;
        if (item->device_key[0] == 0 &&
            memcmp(item->device_key,
                   contact->card.bundle.identity_key, 32) != 0)
            memcpy(item->device_key,
                   contact->card.bundle.identity_key, 32);
    }
    if (item->frame[0] == 1) {
        if (nl_inbox_tag(item->device_key, now, tag) != NL_OK)
            return 0;
    } else {
        cli_session_entry *entry = find_session_hex(item->session_hex);
        if (entry == NULL) {
            nl_err_printf( "item del outbox de una sesion k ya no "
                            "esta: se keda en cola asta caducar\n");
            return 0;
        }
        nl_session_tag_to_peer(&entry->session, now, tag);
    }
    ttl = (item->expires - now) / 1000;
    if (ttl < 1) return 0;
    if (ttl > CLI_RELAY_TTL_SECONDS) ttl = CLI_RELAY_TTL_SECONDS;
    return deposit_frame(addresses, address_count, tag, item->frame,
                         item->frame_len, (int32_t)ttl);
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
        nl_err_printf( "no se pudo guardar el outbox\n");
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
            nl_err_printf( "depositado pero no se pudo guardar el "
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


/* ---- dispositivos vinculados en send/poll (fase L3) ---------------- */

/* Dispositivos de un contacto a los k se puede mandar ahora, como
 * Messenger.recipientDevices: primario siempre, vinculados solo con
 * certificado vivo de la epoca de la tarjeta, i bundle usable o
 * sesion ya abierta con ese aparato. */
static size_t recipient_devices(cli_contact *contact, int64_t now,
                                nl_linked_device out[NL_MAX_DEVICES])
{
    size_t count = 0;
    size_t i;
    if (!contact->has_account) {
        memset(&out[0], 0, sizeof(out[0]));
        out[0].bundle = contact->card.bundle;
        out[0].address_count = contact->card.address_count;
        for (i = 0; i < contact->card.address_count; i++)
            memcpy(out[0].addresses[i], contact->card.addresses[i],
                   sizeof(out[0].addresses[i]));
        return 1;
    }
    for (i = 0; i < contact->account.device_count; i++) {
        const nl_linked_device *device = &contact->account.devices[i];
        int is_primary = memcmp(device->bundle.identity_key,
                                contact->account.account_key, 32) == 0;
        int usable = is_primary ||
                     (device->has_cert &&
                      nl_device_cert_valid_at(&device->cert, now) &&
                      device->cert.revocation_epoch ==
                          contact->account.revocation_epoch);
        int has_session = 0;
        size_t j;
        if (!usable) continue;
        for (j = 0; j < CLI_MAX_SESSIONS; j++)
            if (cli_sessions[j].used &&
                strcmp(cli_sessions[j].contact_id, contact->id) == 0 &&
                memcmp(cli_sessions[j].device_key,
                       device->bundle.identity_key, 32) == 0 &&
                !nl_session_expired(&cli_sessions[j].session, now))
                has_session = 1;
        if (!has_session &&
            !nl_bundle_usable_at(&device->bundle, now))
            continue;
        out[count++] = *device;
    }
    if (count == 0) {
        const nl_linked_device *primary =
            nl_account_card_primary(&contact->account);
        if (primary != NULL) out[count++] = *primary;
    }
    return count;
}

/* Mis otros dispositivos: la tarjeta v3 si soi vinculado, el
 * registro si soi el primario, como Messenger.ownOtherDevices. */
static size_t own_other_devices(int64_t now,
                                nl_linked_device out[NL_MAX_DEVICES])
{
    size_t count = 0;
    size_t i;
    int64_t epoch = has_linked ? linked_card.revocation_epoch
                               : revocation_epoch;
    const nl_linked_device *all = has_linked ? linked_card.devices
                                             : device_registry;
    size_t all_count = has_linked ? linked_card.device_count
                                  : device_registry_count;
    char own_id[33];
    account_id_str(own_id);
    for (i = 0; i < all_count && count < NL_MAX_DEVICES - 1; i++) {
        const nl_linked_device *device = &all[i];
        int has_session = 0;
        size_t j;
        if (memcmp(device->bundle.identity_key, identity.public_key,
                   32) == 0)
            continue;
        if (!device->has_cert ||
            !nl_device_cert_valid_at(&device->cert, now) ||
            device->cert.revocation_epoch != epoch)
            continue;
        for (j = 0; j < CLI_MAX_SESSIONS; j++)
            if (cli_sessions[j].used &&
                strcmp(cli_sessions[j].contact_id, own_id) == 0 &&
                memcmp(cli_sessions[j].device_key,
                       device->bundle.identity_key, 32) == 0 &&
                !nl_session_expired(&cli_sessions[j].session, now))
                has_session = 1;
        if (!has_session &&
            !nl_bundle_usable_at(&device->bundle, now))
            continue;
        out[count++] = *device;
    }
    return count;
}

/* De k cuenta es una clave de dispositivo, como
 * Messenger.resolveAccount: la mia, la de un contacto (primario o
 * vinculado con certificado vivo en su v3) o nadie. Una clave
 * suelta no se resuelve a ninguna cuenta. */
static int resolve_sender_account(const uint8_t device_key[32],
                                  int64_t now, char account_out[33])
{
    size_t i;
    if (memcmp(device_key, identity.public_key, 32) == 0) {
        account_id_str(account_out);
        return 1;
    }
    {
        nl_linked_device own[NL_MAX_DEVICES];
        size_t own_count = own_other_devices(now, own);
        for (i = 0; i < own_count; i++)
            if (memcmp(own[i].bundle.identity_key, device_key, 32) == 0) {
                account_id_str(account_out);
                return 1;
            }
    }
    for (i = 0; i < cli_contact_count; i++) {
        cli_contact *contact = &cli_contacts[i];
        size_t j;
        if (memcmp(contact->card.bundle.identity_key, device_key,
                   32) == 0) {
            memcpy(account_out, contact->id, 33);
            return 1;
        }
        if (!contact->has_account) continue;
        for (j = 0; j < contact->account.device_count; j++) {
            const nl_linked_device *device =
                &contact->account.devices[j];
            if (memcmp(device->bundle.identity_key, device_key, 32) ==
                    0 &&
                memcmp(device_key, contact->account.account_key,
                       32) != 0 &&
                device->has_cert &&
                nl_device_cert_valid_at(&device->cert, now) &&
                device->cert.revocation_epoch ==
                    contact->account.revocation_epoch) {
                memcpy(account_out, contact->id, 33);
                return 1;
            }
        }
    }
    return 0;
}

static void fill_entry_addresses(cli_session_entry *entry,
                                 const nl_linked_device *device)
{
    size_t i;
    entry->address_count = device->address_count;
    for (i = 0; i < device->address_count; i++)
        memcpy(entry->addresses[i], device->addresses[i],
               sizeof(entry->addresses[i]));
}

/* Sesion viva mas reciente con ese aparato de esa cuenta, o una
 * nueba iniciada contra su bundle. NULL si no se puede. */
static cli_session_entry *find_or_create_session(
    const char *account_id, const nl_linked_device *device,
    int64_t now)
{
    cli_session_entry *entry = NULL;
    size_t i;
    for (i = 0; i < CLI_MAX_SESSIONS; i++) {
        cli_session_entry *candidate = &cli_sessions[i];
        if (!candidate->used ||
            strcmp(candidate->contact_id, account_id) != 0 ||
            memcmp(candidate->device_key,
                   device->bundle.identity_key, 32) != 0 ||
            nl_session_expired(&candidate->session, now))
            continue;
        if (entry == NULL ||
            nl_session_created_at(&candidate->session) >
                nl_session_created_at(&entry->session))
            entry = candidate;
    }
    if (entry != NULL) {
        if (entry->address_count == 0)
            fill_entry_addresses(entry, device);
        return entry;
    }
    if (!nl_bundle_usable_at(&device->bundle, now)) return NULL;
    entry = free_session_slot();
    if (entry == NULL) return NULL;
    memset(entry, 0, sizeof(*entry));
    if (nl_session_initiate(&entry->session, &identity,
                            &device->bundle, now, entry->init,
                            sizeof(entry->init),
                            &entry->init_len) != NL_OK) {
        nl_session_wipe(&entry->session);
        memset(entry, 0, sizeof(*entry));
        return NULL;
    }
    entry->used = 1;
    memcpy(entry->contact_id, account_id, strlen(account_id) + 1);
    memcpy(entry->device_key, device->bundle.identity_key, 32);
    fill_entry_addresses(entry, device);
    hex_encode(nl_session_id(&entry->session), 16, entry->hex);
    return entry;
}

/* Guarda varias sesiones i el outbox en un batch: sellar avanza
 * contadores, asi k todo sale junto o no sale nada. */
static int save_sessions_and_outbox(cli_session_entry **entries,
                                    size_t count)
{
    size_t i;
    int rc = 0;
    nl_vault_batch_begin(&vault);
    for (i = 0; i < count; i++)
        if (entries[i] != NULL && save_session_entry(entries[i]) != 0)
            rc = -1;
    if (rc == 0 && save_outbox() != 0) rc = -1;
    if (nl_vault_batch_end(&vault) != NL_OK) rc = -1;
    return rc;
}

/* Deduplicado de mensajes con id comun (TEXT2/SELF_COPY/historial
 * SYNC): Lite no guarda conversaciones, asi k el id visto se marca
 * en el vault con caducidad, acotado para no llenar las 128
 * entradas. */
static int seen_message(const char *chat_id_hex)
{
    char key_name[64];
    snprintf(key_name, sizeof(key_name), "seenMsg/%s", chat_id_hex);
    return nl_vault_has(&vault, key_name);
}

static void mark_seen_message(const char *chat_id_hex, int64_t now)
{
    char key_name[64];
    uint8_t raw[8];
    if (nl_vault_count(&vault) > 110) return;
    snprintf(key_name, sizeof(key_name), "seenMsg/%s", chat_id_hex);
    nl_wire_long_bytes(now + 30LL * CLI_DAY_MILLIS, raw);
    nl_vault_put(&vault, key_name, raw, sizeof(raw));
}

static int64_t next_sync_lamport(void)
{
    static uint8_t raw[8];
    size_t len = 0;
    int64_t clock_value = 0;
    if (nl_vault_get(&vault, "syncClock", raw, sizeof(raw), &len) ==
            NL_OK && len == 8)
        clock_value = nl_wire_to_long(raw);
    clock_value++;
    nl_wire_long_bytes(clock_value, raw);
    nl_vault_put(&vault, "syncClock", raw, sizeof(raw));
    return clock_value;
}

/* Encola un payload en la sesion con ese aparato. Devuelve el
 * indice del outbox o -1. No guarda: el ke llama guarda en batch. */
static int enqueue_to_device(const char *account_id,
                             const nl_linked_device *device,
                             const uint8_t *payload, size_t payload_len,
                             int await_receipt, int64_t now,
                             cli_session_entry **entry_out,
                             char wire_id_out[33])
{
    cli_session_entry *entry =
        find_or_create_session(account_id, device, now);
    if (entry == NULL) return -1;
    if (entry_out != NULL) *entry_out = entry;
    return seal_and_enqueue(entry, payload, payload_len, await_receipt,
                            0, now, wire_id_out);
}

/* Evento SYNC a mis otros aparatos, como Messenger.emitSyncEvent.
 * Sin otros aparatos no cuesta nada. */
static int emit_sync_event(uint8_t type, const uint8_t *body,
                           size_t body_len, int64_t now)
{
    static uint8_t payload[CLI_FRAME_MAX_BYTES];
    static uint8_t event[CLI_FRAME_MAX_BYTES];
    nl_linked_device own[NL_MAX_DEVICES];
    size_t own_count = own_other_devices(now, own);
    cli_session_entry *entries[NL_MAX_DEVICES];
    size_t entry_count = 0;
    size_t event_len = 0;
    size_t payload_len = 0;
    size_t i;
    int queued = 0;
    char own_id[33];
    nl_wire_writer w;
    if (own_count == 0) return 0;
    account_id_str(own_id);
    nl_wire_init(&w, event, sizeof(event));
    nl_wire_long(&w, next_sync_lamport());
    nl_wire_field(&w, identity.public_key, 32);
    nl_wire_byte(&w, type);
    nl_wire_field(&w, body, body_len);
    if (nl_wire_finish(&w, &event_len) != NL_OK) return -1;
    payload[0] = 10; /* SYNC */
    nl_wire_init(&w, payload + 1, sizeof(payload) - 1);
    nl_wire_field(&w, event, event_len);
    if (nl_wire_finish(&w, &payload_len) != NL_OK) return -1;
    for (i = 0; i < own_count; i++) {
        char wire_id[33];
        cli_session_entry *entry = NULL;
        if (enqueue_to_device(own_id, &own[i], payload,
                              1 + payload_len, 0, now, &entry,
                              wire_id) >= 0) {
            entries[entry_count++] = entry;
            queued++;
        }
    }
    if (queued > 0 &&
        save_sessions_and_outbox(entries, entry_count) != 0)
        return -1;
    return queued;
}

static int emit_sync_account_card(int64_t now)
{
    static nl_account_card card;
    static uint8_t body[NL_ACCOUNT_CARD_BYTES_MAX + 8];
    size_t card_len = 0;
    size_t body_len = 0;
    nl_wire_writer w;
    if (my_account_card(&card, now) != 0 ||
        nl_account_card_serialize(&card, body + 8, sizeof(body) - 8,
                                  &card_len) != NL_OK)
        return -1;
    nl_wire_init(&w, body, sizeof(body));
    nl_wire_field(&w, body + 8, card_len);
    if (nl_wire_finish(&w, &body_len) != NL_OK) return -1;
    return emit_sync_event(7, body, body_len, now);
}

/* Foto inicial para un aparato mio recien vinculado: alias,
 * contactos i fin de foto. Lite no guarda historial de chat, asi
 * k no ay mensajes k mandar en la foto, i se dice en la doc. */
static int send_sync_snapshot(const nl_linked_device *device,
                              int64_t now)
{
    static uint8_t body[NL_ACCOUNT_CARD_BYTES_MAX + 64];
    cli_session_entry *entries[1];
    char own_id[33];
    size_t i;
    int queued = 0;
    account_id_str(own_id);
    {
        size_t body_len = 0;
        nl_wire_writer w;
        nl_wire_init(&w, body, sizeof(body));
        nl_wire_text(&w, settings_alias);
        if (nl_wire_finish(&w, &body_len) == NL_OK) {
            static uint8_t payload[1024];
            static uint8_t event[1024];
            size_t event_len = 0;
            size_t payload_len = 0;
            char wire_id[33];
            nl_wire_init(&w, event, sizeof(event));
            nl_wire_long(&w, next_sync_lamport());
            nl_wire_field(&w, identity.public_key, 32);
            nl_wire_byte(&w, 3); /* SYNC_ALIAS */
            nl_wire_field(&w, body, body_len);
            if (nl_wire_finish(&w, &event_len) == NL_OK) {
                payload[0] = 10;
                nl_wire_init(&w, payload + 1, sizeof(payload) - 1);
                nl_wire_field(&w, event, event_len);
                if (nl_wire_finish(&w, &payload_len) == NL_OK &&
                    enqueue_to_device(own_id, device, payload,
                                      1 + payload_len, 0, now,
                                      &entries[0], wire_id) >= 0)
                    queued++;
            }
        }
    }
    for (i = 0; i < cli_contact_count; i++) {
        cli_contact *contact = &cli_contacts[i];
        static uint8_t card_bytes[NL_ACCOUNT_CARD_BYTES_MAX];
        size_t card_len = 0;
        size_t body_len = 0;
        uint8_t kind;
        nl_wire_writer w;
        if (contact->has_account) {
            kind = 3;
            if (nl_account_card_serialize(&contact->account,
                                          card_bytes,
                                          sizeof(card_bytes),
                                          &card_len) != NL_OK)
                continue;
        } else if (contact->card.version >= 2) {
            kind = 2;
            if (nl_card_serialize(&contact->card, card_bytes,
                                  sizeof(card_bytes),
                                  &card_len) != NL_OK)
                continue;
        } else {
            continue;
        }
        nl_wire_init(&w, body, sizeof(body));
        nl_wire_byte(&w, kind);
        nl_wire_field(&w, card_bytes, card_len);
        nl_wire_byte(&w, 0);
        nl_wire_byte(&w, 0);
        if (nl_wire_finish(&w, &body_len) != NL_OK) continue;
        {
            static uint8_t payload[CLI_FRAME_MAX_BYTES];
            static uint8_t event[CLI_FRAME_MAX_BYTES];
            size_t event_len = 0;
            size_t payload_len = 0;
            char wire_id[33];
            nl_wire_init(&w, event, sizeof(event));
            nl_wire_long(&w, next_sync_lamport());
            nl_wire_field(&w, identity.public_key, 32);
            nl_wire_byte(&w, 1); /* SYNC_CONTACT */
            nl_wire_field(&w, body, body_len);
            if (nl_wire_finish(&w, &event_len) != NL_OK) continue;
            payload[0] = 10;
            nl_wire_init(&w, payload + 1, sizeof(payload) - 1);
            nl_wire_field(&w, event, event_len);
            if (nl_wire_finish(&w, &payload_len) != NL_OK) continue;
            if (enqueue_to_device(own_id, device, payload,
                                  1 + payload_len, 0, now,
                                  &entries[0], wire_id) >= 0)
                queued++;
        }
    }
    {
        static uint8_t payload[1024];
        static uint8_t event[1024];
        size_t event_len = 0;
        size_t payload_len = 0;
        char wire_id[33];
        nl_wire_writer w;
        nl_wire_init(&w, event, sizeof(event));
        nl_wire_long(&w, next_sync_lamport());
        nl_wire_field(&w, identity.public_key, 32);
        nl_wire_byte(&w, 8); /* SYNC_SNAPSHOT_END */
        nl_wire_field(&w, NULL, 0);
        if (nl_wire_finish(&w, &event_len) == NL_OK) {
            payload[0] = 10;
            nl_wire_init(&w, payload + 1, sizeof(payload) - 1);
            nl_wire_field(&w, event, event_len);
            if (nl_wire_finish(&w, &payload_len) == NL_OK &&
                enqueue_to_device(own_id, device, payload,
                                  1 + payload_len, 0, now, &entries[0],
                                  wire_id) >= 0)
                queued++;
        }
    }
    if (queued > 0 &&
        save_sessions_and_outbox(entries, 1) != 0)
        return -1;
    return queued;
}

/* Tarjeta v3 nueba a cada dispositivo de cada contacto, como
 * Messenger.broadcastAccountCard. */
static int broadcast_account_card(int64_t now)
{
    static nl_account_card card;
    static uint8_t payload[NL_ACCOUNT_CARD_BYTES_MAX + 1];
    size_t card_len = 0;
    size_t i;
    int queued = 0;
    if (my_account_card(&card, now) != 0 ||
        nl_account_card_serialize(&card, payload + 1,
                                  sizeof(payload) - 1,
                                  &card_len) != NL_OK)
        return -1;
    payload[0] = 11; /* ACCOUNT_CARD */
    for (i = 0; i < cli_contact_count; i++) {
        nl_linked_device devices[NL_MAX_DEVICES];
        size_t device_count =
            recipient_devices(&cli_contacts[i], now, devices);
        size_t j;
        for (j = 0; j < device_count; j++) {
            char wire_id[33];
            cli_session_entry *entry = NULL;
            if (enqueue_to_device(cli_contacts[i].id, &devices[j],
                                  payload, 1 + card_len, 0, now,
                                  &entry, wire_id) >= 0) {
                cli_session_entry *one[1];
                one[0] = entry;
                if (save_sessions_and_outbox(one, 1) == 0) queued++;
            }
        }
    }
    return queued;
}

/* Renueva certificados k caducan en 30 dias o menos (o todos con
 * force), solo el primario, como Messenger.renewDeviceCertificates. */
static int renew_certificates(int force, int64_t now)
{
    size_t i;
    int renewed = 0;
    if (has_linked) return -1;
    for (i = 0; i < device_registry_count; i++) {
        nl_linked_device *device = &device_registry[i];
        if (!device->has_cert) continue;
        if (!force &&
            device->cert.expires_at - now > 30LL * CLI_DAY_MILLIS &&
            device->cert.revocation_epoch == revocation_epoch)
            continue;
        if (nl_device_cert_issue(&device->cert, &identity,
                                 device->bundle.identity_key,
                                 device->cert.device_id,
                                 device->cert.name,
                                 device->cert.platform, &device->bundle,
                                 now, revocation_epoch) != NL_OK)
            return -1;
        renewed++;
    }
    if (renewed > 0) {
        if (save_devices_registry() != 0) return -1;
        emit_sync_account_card(now);
        broadcast_account_card(now);
    }
    return renewed;
}

/* Borra sesiones i cola acia aparatos de un contacto k ya no estan
 * en su tarjeta nueba, como Messenger.purgeRevokedContactDevices. */
static void purge_revoked_contact_devices(cli_contact *contact,
                                          int64_t now)
{
    size_t i;
    if (!contact->has_account) return;
    for (i = 0; i < CLI_MAX_SESSIONS; i++) {
        cli_session_entry *entry = &cli_sessions[i];
        int alive = 0;
        size_t j;
        if (!entry->used ||
            strcmp(entry->contact_id, contact->id) != 0)
            continue;
        for (j = 0; j < contact->account.device_count; j++) {
            const nl_linked_device *device =
                &contact->account.devices[j];
            if (memcmp(device->bundle.identity_key,
                       entry->device_key, 32) == 0 &&
                (memcmp(device->bundle.identity_key,
                        contact->account.account_key, 32) == 0 ||
                 (device->has_cert &&
                  nl_device_cert_valid_at(&device->cert, now) &&
                  device->cert.revocation_epoch ==
                      contact->account.revocation_epoch)))
                alive = 1;
        }
        if (!alive) {
            char key_name[64];
            snprintf(key_name, sizeof(key_name), "session/%s",
                     entry->hex);
            nl_vault_delete(&vault, key_name);
            remove_session_entry(entry);
        }
    }
    i = 0;
    while (i < cli_outbox_count) {
        int alive = 1;
        size_t j;
        if (strcmp(cli_outbox[i].contact_id, contact->id) == 0) {
            alive = 0;
            for (j = 0; j < contact->account.device_count; j++)
                if (memcmp(contact->account.devices[j]
                               .bundle.identity_key,
                           cli_outbox[i].device_key, 32) == 0)
                    alive = 1;
        }
        if (!alive) outbox_remove_at(i);
        else i++;
    }
    save_outbox();
}

static int cmd_send(int argc, char **argv)
{
    static uint8_t payload[CLI_TEXT_MAX_BYTES + 512];
    static uint8_t self_payload[NL_ACCOUNT_CARD_BYTES_MAX + 4096];
    int64_t now = nl_now_millis();
    cli_contact *contact = NULL;
    size_t text_len = 0;
    size_t i;
    int matches = 0;
    int rc = 1;
    nl_linked_device devices[NL_MAX_DEVICES];
    nl_linked_device own[NL_MAX_DEVICES];
    size_t device_count;
    size_t own_count;
    int fanout;
    uint8_t chat_id[16];
    char chat_id_hex[33];
    size_t payload_len;
    cli_session_entry *entries[2 * NL_MAX_DEVICES];
    size_t entry_count = 0;
    int queued = 0;
    int deposited = 0;
    char first_wire_id[33] = "";

    if (argc < 5) return 2;
    for (i = 4; i < (size_t)argc; i++) {
        if (i > 4) text_len += 1;
        text_len += strlen(argv[i]);
    }
    if (text_len == 0 || text_len > CLI_TEXT_MAX_BYTES) {
        nl_err_printf( "texto de %lu bytes: en Lite el maximo es "
                        "%u, por k el outbox entero tiene k caber en "
                        "un valor del vault de 32 KiB\n",
                (unsigned long)text_len, CLI_TEXT_MAX_BYTES);
        return 2;
    }
    if (open_vault(argv[2], 0) != 0) return 1;
    if (load_state(now) != 0 || load_contacts() != 0 ||
        load_sessions(now) != 0 || load_outbox(now) != 0)
        goto done;
    for (i = 0; i < cli_contact_count; i++) {
        if (strcmp(cli_contacts[i].alias, argv[3]) == 0 ||
            (is_hex_text(argv[3], 32) &&
             id_equal_ci(cli_contacts[i].id, argv[3]))) {
            contact = &cli_contacts[i];
            matches++;
        }
    }
    if (matches == 0) {
        nl_err_printf( "contacto no encontrado: %s\n", argv[3]);
        goto done;
    }
    if (matches > 1) {
        nl_err_printf( "contacto ambiguo: %s casa con %d contactos, "
                        "usa el id\n", argv[3], matches);
        goto done;
    }
    device_count = recipient_devices(contact, now, devices);
    own_count = own_other_devices(now, own);
    /* Como Messenger.send: 1:1 contra v2 sin aparatos propios ni
     * vinculado no cambia de formato; en cuanto ay fan-out o soi
     * vinculado ba TEXT2 con id comun i copia para mis aparatos. */
    fanout = !(device_count == 1 && own_count == 0 && !has_linked &&
               !contact->has_account);
    if (nl_random_bytes(chat_id, sizeof(chat_id)) != 0) goto done;
    hex_encode(chat_id, sizeof(chat_id), chat_id_hex);
    if (fanout) {
        static uint8_t text_bytes[CLI_TEXT_MAX_BYTES];
        size_t at = 0;
        nl_wire_writer w;
        size_t inner_len = 0;
        for (i = 4; i < (size_t)argc; i++) {
            size_t word_len = strlen(argv[i]);
            if (i > 4) text_bytes[at++] = ' ';
            memcpy(text_bytes + at, argv[i], word_len);
            at += word_len;
        }
        payload[0] = 8; /* TEXT2 */
        nl_wire_init(&w, payload + 1, sizeof(payload) - 1);
        nl_wire_field(&w, chat_id, sizeof(chat_id));
        nl_wire_long(&w, now);
        nl_wire_field(&w, text_bytes, text_len);
        if (nl_wire_finish(&w, &inner_len) != NL_OK) goto done;
        payload_len = 1 + inner_len;
        nl_wipe(text_bytes, sizeof(text_bytes));
    } else {
        size_t at = 1;
        payload[0] = 1; /* TEXT de siempre */
        for (i = 4; i < (size_t)argc; i++) {
            size_t word_len = strlen(argv[i]);
            if (i > 4) payload[at++] = ' ';
            memcpy(payload + at, argv[i], word_len);
            at += word_len;
        }
        payload_len = 1 + text_len;
    }
    /* Sitio en el outbox para todas las copias antes de sellar:
     * cada copia ocupa el texto mas el sobre, i las sesiones
     * nuebas llevan la iniciacion delante. */
    {
        size_t copies = device_count + (fanout ? own_count : 0);
        size_t estimate = outbox_wire_len() +
                          copies * outbox_item_wire_len(
                                       payload_len + 512 +
                                       NL_INITIATION_MAX);
        if (cli_outbox_count + copies > CLI_MAX_OUTBOX_ITEMS ||
            estimate > NL_VAULT_VALUE_MAX) {
            nl_err_printf( "no cabe el fan-out en el outbox de "
                            "Lite (%lu copias): texto mas corto o "
                            "espera a k salga lo k ay en cola\n",
                    (unsigned long)copies);
            goto done;
        }
    }
    for (i = 0; i < device_count; i++) {
        char wire_id[33];
        cli_session_entry *entry = NULL;
        /* Rekey por cadencia en sesiones establecidas, como antes. */
        cli_session_entry *existing =
            find_or_create_session(contact->id, &devices[i], now);
        if (existing != NULL && existing->init_len == 0 &&
            nl_session_rekey_due(&existing->session, now, 0)) {
            static uint8_t offer_payload[CLI_REKEY_MAX_BYTES + 1];
            size_t offer_len = 0;
            char offer_wire_id[33];
            offer_payload[0] = 5;
            if (nl_session_make_rekey_offer(
                    &existing->session, now, offer_payload + 1,
                    sizeof(offer_payload) - 1, &offer_len) == NL_OK &&
                offer_len > 0 &&
                seal_and_enqueue(existing, offer_payload,
                                 1 + offer_len, 0, 0, now,
                                 offer_wire_id) >= 0)
                entries[entry_count++] = existing;
            nl_wipe(offer_payload, sizeof(offer_payload));
        }
        if (enqueue_to_device(contact->id, &devices[i], payload,
                              payload_len, 1, now, &entry,
                              wire_id) >= 0) {
            int already = 0;
            size_t j;
            for (j = 0; j < entry_count; j++)
                if (entries[j] == entry) already = 1;
            if (!already) entries[entry_count++] = entry;
            if (first_wire_id[0] == '\0')
                memcpy(first_wire_id, wire_id, sizeof(first_wire_id));
            queued++;
        } else {
            nl_err_printf( "copia para un dispositivo de %s no "
                            "encolada\n", contact->alias);
        }
    }
    if (queued == 0) {
        nl_err_printf( "no se pudo encolar el mensaje para %s\n",
                contact->alias);
        goto done;
    }
    if (fanout && own_count > 0) {
        /* Copia para mis otros aparatos, con la tarjeta del
         * contacto por si ese aparato aun no lo conoce. */
        static uint8_t card_bytes[NL_ACCOUNT_CARD_BYTES_MAX];
        size_t card_len = 0;
        uint8_t card_kind = 0;
        size_t inner_len = 0;
        nl_wire_writer w;
        char own_id[33];
        account_id_str(own_id);
        if (contact->has_account) {
            card_kind = 3;
            nl_account_card_serialize(&contact->account, card_bytes,
                                      sizeof(card_bytes), &card_len);
        } else if (contact->card.version >= 2) {
            card_kind = 2;
            nl_card_serialize(&contact->card, card_bytes,
                              sizeof(card_bytes), &card_len);
        }
        self_payload[0] = 9; /* SELF_COPY */
        nl_wire_init(&w, self_payload + 1, sizeof(self_payload) - 1);
        nl_wire_text(&w, contact->id);
        nl_wire_text(&w, contact->alias);
        nl_wire_field(&w, chat_id, sizeof(chat_id));
        nl_wire_long(&w, now);
        {
            static uint8_t text_bytes[CLI_TEXT_MAX_BYTES];
            size_t at = 0;
            for (i = 4; i < (size_t)argc; i++) {
                size_t word_len = strlen(argv[i]);
                if (i > 4) text_bytes[at++] = ' ';
                memcpy(text_bytes + at, argv[i], word_len);
                at += word_len;
            }
            nl_wire_field(&w, text_bytes, text_len);
            nl_wipe(text_bytes, sizeof(text_bytes));
        }
        nl_wire_byte(&w, card_kind);
        nl_wire_field(&w, card_bytes, card_len);
        if (nl_wire_finish(&w, &inner_len) == NL_OK) {
            for (i = 0; i < own_count; i++) {
                char wire_id[33];
                cli_session_entry *entry = NULL;
                if (enqueue_to_device(own_id, &own[i], self_payload,
                                      1 + inner_len, 0, now, &entry,
                                      wire_id) >= 0) {
                    int already = 0;
                    size_t j;
                    for (j = 0; j < entry_count; j++)
                        if (entries[j] == entry) already = 1;
                    if (!already) entries[entry_count++] = entry;
                }
            }
        }
        nl_wipe(self_payload, sizeof(self_payload));
    }
    if (save_sessions_and_outbox(entries, entry_count) != 0) {
        nl_err_printf( "no se pudo guardar sesiones i outbox: no "
                        "deposito nada\n");
        goto done;
    }
    /* Depositar cada copia encolada; sin recibo sale de la cola,
     * con recibo se keda marcada asta k llegue. */
    i = 0;
    while (i < cli_outbox_count) {
        cli_outbox_item *item = &cli_outbox[i];
        if (item->transport_state != 0) {
            i++;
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
    }
    if (save_outbox() != 0)
        nl_err_printf( "ojo: no se pudo guardar el estado del "
                        "outbox tras depositar\n");
    nl_out_printf("mensaje %s: %d copias encoladas, %d en el rele\n",
           fanout ? chat_id_hex : first_wire_id, queued, deposited);
    rc = deposited > 0 ? 0 : 1;
    if (rc != 0)
        nl_err_printf( "ningun rele acepto el mensaje: keda en "
                        "cola i saldra en el proximo poll\n");
done:
    nl_wipe(payload, sizeof(payload));
    nl_wipe(self_payload, sizeof(self_payload));
    wipe_all_sessions();
    nl_wipe(cli_outbox, sizeof(cli_outbox));
    client_close_vault();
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
        nl_err_printf( "no se pudieron podar los initSeen "
                        "caducados\n");
}


/* Aplica un evento SYNC de un aparato mio, como
 * Messenger.applySyncEvent. Lite no guarda conversaciones: el
 * historial se enseña al llegar i se deduplica por id, el estado
 * se enseña, los grupos se saltan (Lite todabia no tiene grupos).
 * Devuelve 1 si el evento era valido. */
static int apply_sync_event(cli_session_entry *entry,
                            const uint8_t *raw, size_t raw_len,
                            int64_t now)
{
    nl_wire_field_view f[4];
    size_t count = 0;
    int64_t lamport;
    const uint8_t *body;
    size_t body_len;
    if (nl_wire_split(raw, raw_len, f, 4, CLI_PLAIN_MAX_BYTES,
                      &count) != NL_OK || count != 4 ||
        f[0].len != 8 || f[1].len != 32 || f[2].len != 1)
        return 0;
    lamport = nl_wire_to_long(f[0].data);
    if (memcmp(f[1].data, entry->device_key, 32) != 0) return 0;
    {
        static uint8_t clock_raw[8];
        size_t len = 0;
        int64_t clock_value = 0;
        if (nl_vault_get(&vault, "syncClock", clock_raw,
                         sizeof(clock_raw), &len) == NL_OK && len == 8)
            clock_value = nl_wire_to_long(clock_raw);
        if (lamport > clock_value) {
            nl_wire_long_bytes(lamport, clock_raw);
            nl_vault_put(&vault, "syncClock", clock_raw,
                         sizeof(clock_raw));
        }
    }
    body = f[3].data;
    body_len = f[3].len;
    switch (f[2].data[0]) {
    case 1: { /* SYNC_CONTACT */
        nl_wire_field_view b[4];
        size_t bcount = 0;
        if (nl_wire_split(body, body_len, b, 4,
                          NL_ACCOUNT_CARD_BYTES_MAX, &bcount) != NL_OK ||
            bcount != 4 || b[0].len != 1)
            return 0;
        if (b[0].data[0] == 3) {
            static nl_account_card account;
            char id[33];
            char own_id[33];
            if (nl_account_card_parse(&account, b[1].data, b[1].len,
                                      now, 1) != NL_OK)
                return 1; /* caducada: se salta, no tumba el lote */
            nl_contact_id(account.account_key, id);
            account_id_str(own_id);
            if (strcmp(id, own_id) == 0) return 1;
            if (account.generation < highest_generation_seen(id))
                return 1;
            {
                static nl_card view;
                primary_view_card(&account, &view);
                if (save_contact_record(account.alias, id, &view,
                                        &account,
                                        b[2].len == 1 &&
                                            b[2].data[0] == 1,
                                        b[3].len == 1 &&
                                            b[3].data[0] == 1) != 0)
                    return 0;
            }
            load_contacts();
            nl_out_printf("contacto sincronizado: %s %s\n", account.alias,
                   id);
        } else if (b[0].data[0] == 2) {
            static nl_card card;
            char id[33];
            char own_id[33];
            if (nl_card_parse(&card, b[1].data, b[1].len) != NL_OK)
                return 1;
            nl_contact_id(card.bundle.identity_key, id);
            account_id_str(own_id);
            if (strcmp(id, own_id) == 0) return 1;
            if (card.generation < highest_generation_seen(id))
                return 1;
            if (save_contact_record(card.alias, id, &card, NULL,
                                    b[2].len == 1 && b[2].data[0] == 1,
                                    b[3].len == 1 && b[3].data[0] == 1) !=
                0)
                return 0;
            load_contacts();
            nl_out_printf("contacto sincronizado: %s %s\n", card.alias, id);
        } else {
            return 0;
        }
        nl_out_flush();
        return 1;
    }
    case 2: { /* SYNC_CONTACT_DELETE */
        nl_wire_field_view b[2];
        size_t bcount = 0;
        char id[33];
        char key_name[64];
        size_t i;
        if (nl_wire_split(body, body_len, b, 2, 128, &bcount) != NL_OK ||
            bcount != 2 || field_to_text(id, sizeof(id), b[0]) != 0)
            return 0;
        snprintf(key_name, sizeof(key_name), "contact/%s", id);
        nl_vault_delete(&vault, key_name);
        for (i = 0; i < CLI_MAX_SESSIONS; i++)
            if (cli_sessions[i].used &&
                strcmp(cli_sessions[i].contact_id, id) == 0) {
                snprintf(key_name, sizeof(key_name), "session/%s",
                         cli_sessions[i].hex);
                nl_vault_delete(&vault, key_name);
                remove_session_entry(&cli_sessions[i]);
            }
        i = 0;
        while (i < cli_outbox_count) {
            if (strcmp(cli_outbox[i].contact_id, id) == 0)
                outbox_remove_at(i);
            else
                i++;
        }
        save_outbox();
        load_contacts();
        nl_out_printf("contacto borrado por sincronizacion: %s\n", id);
        nl_out_flush();
        return 1;
    }
    case 3: { /* SYNC_ALIAS */
        nl_wire_field_view b[1];
        size_t bcount = 0;
        char alias[NL_ALIAS_MAX + 1];
        if (nl_wire_split(body, body_len, b, 1, 256, &bcount) != NL_OK ||
            bcount != 1 ||
            field_to_text(alias, sizeof(alias), b[0]) != 0)
            return 0;
        if (strcmp(alias, settings_alias) != 0) {
            static uint8_t raw_settings[4096];
            static char relays[8 * (NL_ADDRESS_MAX + 1)];
            size_t at = 0;
            size_t len = 0;
            size_t i;
            nl_wire_writer w;
            memcpy(settings_alias, alias, sizeof(settings_alias));
            relays[0] = '\0';
            for (i = 0; i < settings_relay_count; i++) {
                size_t relay_len = strlen(settings_relays[i]);
                if (at > 0) relays[at++] = '\n';
                memcpy(relays + at, settings_relays[i], relay_len);
                at += relay_len;
                relays[at] = '\0';
            }
            nl_wire_init(&w, raw_settings, sizeof(raw_settings));
            nl_wire_text(&w, settings_alias);
            nl_wire_text(&w, "47110");
            nl_wire_text(&w, relays);
            nl_wire_text(&w, "");
            if (nl_wire_finish(&w, &len) == NL_OK)
                nl_vault_put(&vault, "settings", raw_settings, len);
            nl_out_printf("alias de la cuenta sincronizado: %s\n",
                   settings_alias);
            nl_out_flush();
        }
        return 1;
    }
    case 4: { /* SYNC_STATE */
        nl_wire_field_view b[3];
        size_t bcount = 0;
        char conv[33];
        char msg_id[64];
        if (nl_wire_split(body, body_len, b, 3, 256, &bcount) != NL_OK ||
            bcount != 3 || b[2].len != 1 ||
            field_to_text(conv, sizeof(conv), b[0]) != 0 ||
            field_to_text(msg_id, sizeof(msg_id), b[1]) != 0)
            return 0;
        nl_out_printf("estado sincronizado: mensaje %s estado %u\n", msg_id,
               b[2].data[0]);
        nl_out_flush();
        return 1;
    }
    case 5: { /* SYNC_HISTORY: se enseña, no se guarda */
        static nl_wire_field_view b[512];
        size_t bcount = 0;
        char conv[64];
        size_t i;
        if (nl_wire_split(body, body_len, b, 512, 131072, &bcount) !=
                NL_OK || bcount == 0 ||
            field_to_text(conv, sizeof(conv), b[0]) != 0)
            return 0;
        for (i = 1; i < bcount; i++) {
            nl_wire_field_view m[7];
            size_t mcount = 0;
            char msg_id[64];
            if (nl_wire_split(b[i].data, b[i].len, m, 7, 131072,
                              &mcount) != NL_OK || mcount < 6 ||
                field_to_text(msg_id, sizeof(msg_id), m[0]) != 0)
                continue;
            if (seen_message(msg_id)) continue;
            mark_seen_message(msg_id, now);
            nl_out_printf("historial %s: %s", conv,
                   m[1].len == 1 && m[1].data[0] == 1 ? "yo: " : "");
            fwrite(m[3].data, 1, m[3].len, stdout);
            nl_out_putchar('\n');
        }
        nl_out_flush();
        return 1;
    }
    case 6: { /* SYNC_REQUEST: solo el primario manda la foto */
        nl_linked_device own[NL_MAX_DEVICES];
        size_t own_count;
        size_t i;
        if (has_linked) return 1;
        renew_certificates(0, now);
        own_count = own_other_devices(now, own);
        for (i = 0; i < own_count; i++)
            if (memcmp(own[i].bundle.identity_key, entry->device_key,
                       32) == 0)
                send_sync_snapshot(&own[i], now);
        return 1;
    }
    case 7: { /* SYNC_ACCOUNT_CARD: renovacion o mi revocacion */
        nl_wire_field_view b[1];
        size_t bcount = 0;
        static nl_account_card card;
        const nl_linked_device *mine;
        if (!has_linked) return 1;
        if (nl_wire_split(body, body_len, b, 1,
                          NL_ACCOUNT_CARD_BYTES_MAX, &bcount) != NL_OK ||
            bcount != 1 ||
            nl_account_card_parse(&card, b[0].data, b[0].len, now,
                                  1) != NL_OK)
            return 0;
        if (memcmp(card.account_key, linked_cert.account_key, 32) != 0)
            return 0;
        if (card.generation < linked_card.generation ||
            card.revocation_epoch < linked_cert.revocation_epoch)
            return 1; /* rollback: se ignora */
        mine = nl_account_card_find(&card, identity.public_key);
        if (mine == NULL || !mine->has_cert) {
            /* Me an revocado: cliente honesto, me desvinculo, borro
             * sesiones i cola con la cuenta i dejo de enviar como
             * ella. Lo ya sincronizado no se borra solo. */
            char own_id[33];
            size_t i;
            account_id_str(own_id);
            has_linked = 0;
            memset(&linked_cert, 0, sizeof(linked_cert));
            memset(&linked_card, 0, sizeof(linked_card));
            nl_vault_delete(&vault, "linked");
            {
                uint8_t raw_epoch[8];
                nl_wire_long_bytes(card.revocation_epoch, raw_epoch);
                nl_vault_put(&vault, "revokedDevice", raw_epoch,
                             sizeof(raw_epoch));
            }
            for (i = 0; i < CLI_MAX_SESSIONS; i++)
                if (cli_sessions[i].used &&
                    strcmp(cli_sessions[i].contact_id, own_id) == 0) {
                    char key_name[64];
                    snprintf(key_name, sizeof(key_name), "session/%s",
                             cli_sessions[i].hex);
                    nl_vault_delete(&vault, key_name);
                    remove_session_entry(&cli_sessions[i]);
                }
            i = 0;
            while (i < cli_outbox_count) {
                if (strcmp(cli_outbox[i].contact_id, own_id) == 0)
                    outbox_remove_at(i);
                else
                    i++;
            }
            save_outbox();
            nl_out_printf("este dispositivo a sido revocado: me e "
                   "desvinculado de la cuenta\n");
            nl_out_flush();
            return 1;
        }
        linked_cert = mine->cert;
        linked_card = card;
        nl_vault_delete(&vault, "revokedDevice");
        if (save_linked_state() != 0) return 0;
        nl_out_printf("certificado de dispositivo renovado, asta %lld\n",
               (long long)linked_cert.expires_at);
        nl_out_flush();
        return 1;
    }
    case 8: { /* SYNC_SNAPSHOT_END */
        uint8_t one = 1;
        nl_vault_put(&vault, "syncDone", &one, 1);
        nl_out_printf("foto de sincronizacion recibida\n");
        nl_out_flush();
        return 1;
    }
    case 9: /* SYNC_GROUP: Lite todabia no tiene grupos */
        return 1;
    default:
        return 0;
    }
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
    char own_id[33];
    int is_own;
    cli_frame_result result = CLI_FRAME_INVALID;

    account_id_str(own_id);
    is_own = strcmp(entry->contact_id, own_id) == 0;
    status = nl_session_open(&entry->session, packet, packet_len, now,
                             plain, sizeof(plain), &plain_len, msg_id);
    if (status == NL_SESSION_REPLAY) {
        if (!is_own && find_contact_id(entry->contact_id) != NULL) {
            int enqueued = enqueue_receipt(entry, msg_id, now);
            int saved = enqueued >= 0
                            ? save_session_and_outbox(entry)
                            : save_session_entry(entry);
            if (saved != 0)
                nl_err_printf( "no se pudo guardar la sesion/el "
                                "recibo reenviado\n");
        }
        return CLI_FRAME_DUPLICATE;
    }
    if (status != NL_OK) return CLI_FRAME_INVALID;
    if (entry->init_len > 0) entry->init_len = 0;
    if (save_session_entry(entry) != 0) {
        nl_err_printf( "no se pudo guardar la sesion tras abrir: "
                        "conservo el blob\n");
        result = CLI_FRAME_INTERNAL;
        goto done;
    }
    if (plain_len == 0) {
        result = CLI_FRAME_INVALID;
        goto done;
    }
    contact = find_contact_id(entry->contact_id);
    if (contact == NULL && !is_own) {
        nl_err_printf( "mensaje de una sesion sin contacto "
                        "conocido: conservo el blob\n");
        result = CLI_FRAME_UNKNOWN;
        goto done;
    }
    switch (plain[0]) {
    case 1:   /* TEXT */
    case 8: { /* TEXT2 con id comun de fan-out */
        const uint8_t *text = plain + 1;
        size_t text_len = plain_len - 1;
        char chat_id_hex[33] = "";
        if (is_own || contact == NULL) {
            result = CLI_FRAME_INVALID;
            break;
        }
        if (plain[0] == 8) {
            nl_wire_field_view f[3];
            size_t count = 0;
            if (nl_wire_split(plain + 1, plain_len - 1, f, 3, 8192,
                              &count) != NL_OK || count != 3 ||
                f[0].len != 16 || f[1].len != 8) {
                result = CLI_FRAME_INVALID;
                break;
            }
            hex_encode(f[0].data, 16, chat_id_hex);
            text = f[2].data;
            text_len = f[2].len;
        }
        if (text_len == 0) {
            result = CLI_FRAME_INVALID;
            break;
        }
        if (chat_id_hex[0] != '\0' && seen_message(chat_id_hex)) {
            result = CLI_FRAME_DUPLICATE;
            break;
        }
        nl_out_printf("%s: ", contact->alias);
        fwrite(text, 1, text_len, stdout);
        nl_out_putchar('\n');
        nl_out_flush();
        if (chat_id_hex[0] != '\0')
            mark_seen_message(chat_id_hex, now);
        if (enqueue_receipt(entry, msg_id, now) < 0 ||
            save_session_and_outbox(entry) != 0)
            nl_err_printf( "texto recibido pero el recibo no se "
                            "pudo encolar/guardar\n");
        result = CLI_FRAME_ACCEPT;
        break;
    }
    case 9: { /* SELF_COPY de otro aparato mio */
        nl_wire_field_view f[7];
        size_t count = 0;
        char conv_id[33];
        char alias[NL_ALIAS_MAX + 1];
        char chat_id_hex[33];
        if (!is_own ||
            memcmp(entry->device_key, identity.public_key, 32) == 0 ||
            nl_wire_split(plain + 1, plain_len - 1, f, 7,
                          NL_ACCOUNT_CARD_BYTES_MAX, &count) != NL_OK ||
            count != 7 || f[2].len != 16 || f[3].len != 8 ||
            f[5].len != 1 ||
            field_to_text(conv_id, sizeof(conv_id), f[0]) != 0 ||
            field_to_text(alias, sizeof(alias), f[1]) != 0) {
            result = CLI_FRAME_INVALID;
            break;
        }
        hex_encode(f[2].data, 16, chat_id_hex);
        if (seen_message(chat_id_hex)) {
            result = CLI_FRAME_DUPLICATE;
            break;
        }
        /* Si aun no conozco al contacto, la copia trae su tarjeta. */
        if (find_contact_id(conv_id) == NULL && f[6].len > 0) {
            if (f[5].data[0] == 3) {
                static nl_account_card account;
                if (nl_account_card_parse(&account, f[6].data,
                                          f[6].len, now, 1) == NL_OK) {
                    static nl_card view;
                    primary_view_card(&account, &view);
                    save_contact_record(account.alias, conv_id, &view,
                                        &account, 0, 0);
                    load_contacts();
                }
            } else if (f[5].data[0] == 2) {
                static nl_card card;
                if (nl_card_parse(&card, f[6].data, f[6].len) == NL_OK) {
                    save_contact_record(card.alias, conv_id, &card,
                                        NULL, 0, 0);
                    load_contacts();
                }
            }
        }
        nl_out_printf("yo (otro aparato) -> %s: ", alias);
        fwrite(f[4].data, 1, f[4].len, stdout);
        nl_out_putchar('\n');
        nl_out_flush();
        mark_seen_message(chat_id_hex, now);
        result = CLI_FRAME_ACCEPT;
        break;
    }
    case 2: { /* RECEIPT */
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
            nl_err_printf( "recibo recibido pero no se pudo "
                            "guardar el outbox\n");
        nl_out_printf("recibo %s: %s %s\n",
               f[1].data[0] == 2 ? "leido" : "entregado",
               contact != NULL ? contact->alias : "mi cuenta",
               receipt_id);
        nl_out_flush();
        result = CLI_FRAME_ACCEPT;
        break;
    }
    case 10: { /* SYNC solo entre aparatos de mi cuenta */
        static nl_wire_field_view events[256];
        size_t count = 0;
        size_t i;
        int ok = 1;
        char resolved[33];
        if (!is_own ||
            memcmp(entry->device_key, identity.public_key, 32) == 0 ||
            !resolve_sender_account(entry->device_key, now, resolved) ||
            strcmp(resolved, own_id) != 0 ||
            nl_wire_split(plain + 1, plain_len - 1, events, 256,
                          CLI_PLAIN_MAX_BYTES, &count) != NL_OK) {
            result = CLI_FRAME_INVALID;
            break;
        }
        for (i = 0; i < count; i++)
            if (!apply_sync_event(entry, events[i].data,
                                  events[i].len, now))
                ok = 0;
        result = ok ? CLI_FRAME_ACCEPT : CLI_FRAME_INVALID;
        break;
    }
    case 11: { /* ACCOUNT_CARD nueba de un contacto */
        static nl_account_card account;
        char id[33];
        int verified = 0;
        int via_group = 0;
        int had_account = 0;
        static nl_account_card old_account;
        if (is_own || contact == NULL ||
            nl_account_card_parse(&account, plain + 1, plain_len - 1,
                                  now, 1) != NL_OK) {
            result = CLI_FRAME_INVALID;
            break;
        }
        nl_contact_id(account.account_key, id);
        if (strcmp(id, contact->id) != 0) {
            result = CLI_FRAME_INVALID;
            break;
        }
        read_saved_contact(id, &verified, &via_group, &old_account,
                           &had_account);
        if (had_account &&
            (account.generation < old_account.generation ||
             account.revocation_epoch <
                 old_account.revocation_epoch)) {
            result = CLI_FRAME_ACCEPT; /* vieja: se ignora */
            break;
        }
        {
            static nl_card view;
            primary_view_card(&account, &view);
            if (save_contact_record(account.alias, id, &view,
                                    &account, verified,
                                    via_group) != 0) {
                result = CLI_FRAME_INTERNAL;
                break;
            }
        }
        load_contacts();
        contact = find_contact_id(id);
        if (contact != NULL)
            purge_revoked_contact_devices(contact, now);
        nl_out_printf("tarjeta de cuenta actualizada: %s, %lu "
               "dispositivos, epoca %lld\n",
               account.alias, (unsigned long)account.device_count,
               (long long)account.revocation_epoch);
        nl_out_flush();
        result = CLI_FRAME_ACCEPT;
        break;
    }
    case 5:
    case 6:
    case 7: {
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
            nl_err_printf( "rekey tipo %u rechazado por la sesion\n",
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
                nl_err_printf( "respuesta de rekey no encolada\n");
        }
        if (save_session_and_outbox(entry) != 0)
            nl_err_printf( "no se pudo guardar la sesion tras el "
                            "rekey\n");
        result = CLI_FRAME_ACCEPT;
        break;
    }
    default:
        nl_err_printf( "payload tipo %u no soportado en Lite\n",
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
        if (frame_len - 1 > CLI_PLAIN_MAX_BYTES) return CLI_FRAME_INVALID;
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

        if (nl_wire_split(frame + 1, frame_len - 1, parts, 2,
                          CLI_PLAIN_MAX_BYTES, &count) != NL_OK ||
            count != 2 || parts[0].len == 0 ||
            parts[0].len > NL_INITIATION_MAX || parts[1].len == 0 ||
            parts[1].len > CLI_PLAIN_MAX_BYTES)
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
            nl_err_printf( "sin sitio para una sesion nueba "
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
        /* El remitente puede ser un dispositivo vinculado de un
         * contacto o de mi propia cuenta: se resuelve a su cuenta
         * solo si esta en la tarjeta v3 con certificado vivo. */
        if (!resolve_sender_account(sender_identity, now, sender_id)) {
            char device_id[33];
            nl_contact_id(sender_identity, device_id);
            nl_err_printf( "iniciacion de un remitente no conocido "
                            "(%s): conservo el blob\n", device_id);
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
        {
            /* Direcciones del aparato remitente para responder. */
            char own_id[33];
            account_id_str(own_id);
            if (strcmp(sender_id, own_id) == 0) {
                nl_linked_device own[NL_MAX_DEVICES];
                size_t own_count = own_other_devices(now, own);
                size_t j;
                for (j = 0; j < own_count; j++)
                    if (memcmp(own[j].bundle.identity_key,
                               sender_identity, 32) == 0)
                        fill_entry_addresses(entry, &own[j]);
            } else {
                contact = find_contact_id(sender_id);
                if (contact != NULL) {
                    nl_linked_device devices[NL_MAX_DEVICES];
                    size_t device_count =
                        recipient_devices(contact, now, devices);
                    size_t j;
                    for (j = 0; j < device_count; j++)
                        if (memcmp(devices[j].bundle.identity_key,
                                   sender_identity, 32) == 0)
                            fill_entry_addresses(entry, &devices[j]);
                }
            }
        }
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
                nl_err_printf( "no se pudo guardar el initSeen\n");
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
                        nl_err_printf( "oferta de rekey forzada no "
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
    /* El primario renueva solo los certificados k caducan en 30
     * dias, como Messenger al arrancar. */
    if (!has_linked && device_registry_count > 0)
        renew_certificates(0, now);
    /* Un vinculado k nunca recibio la foto inicial la pide, con
     * freno de una ora para no spamear al primario en cada poll. */
    if (has_linked && !nl_vault_has(&vault, "syncDone")) {
        uint8_t raw[8];
        size_t len = 0;
        int64_t last = 0;
        if (nl_vault_get(&vault, "syncRequestedAt", raw, sizeof(raw),
                         &len) == NL_OK && len == 8)
            last = nl_wire_to_long(raw);
        if (now - last > 3600LL * 1000) {
            nl_wire_long_bytes(now, raw);
            nl_vault_put(&vault, "syncRequestedAt", raw, sizeof(raw));
            emit_sync_event(6, NULL, 0, now);
        }
    }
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
        nl_err_printf( "sin reles propios en settings: no ay "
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
            nl_err_printf( "rele de settings no valido: %s\n",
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
                                nl_err_printf( "no se pudieron "
                                                "borrar blobs del "
                                                "buzon\n");
                            deletable = 0;
                        }
                    }
                }
                if (delete_seqs(&addr, tags[j], claim_seed, seqs,
                                deletable, now) != 0)
                    nl_err_printf( "no se pudieron borrar blobs "
                                    "del buzon\n");
                if (!page.has_more) break;
                if (page.cursor == cursor) break; /* no girar en balde */
                cursor = page.cursor;
                if (pages >= 32) truncated = 1;
            }
            if (truncated)
                nl_err_printf( "buzon con demasiadas paginas: paro "
                                "en 32, el resto en el proximo poll\n");
            nl_wipe(claim_seed, sizeof(claim_seed));
        }
    }
    /* Todo lo saliente del poll (recibos, rekey, lo k kedaba en
     * cola) sale por el outbox en el flush final. */
    if (flush_outbox(now) < 0) rc = 1;
    else rc = fetched > 0 ? 0 : 1;
    nl_err_printf(
            "poll: %ld aceptados, %ld duplicados, %ld invalidos, "
            "%ld conservados, %lu en cola\n",
            accepted, duplicates, invalid, conserved,
            (unsigned long)cli_outbox_count);
done:
    nl_wipe(reply, sizeof(reply));
    wipe_all_sessions();
    nl_wipe(cli_outbox, sizeof(cli_outbox));
    client_close_vault();
    nl_wipe(&identity, sizeof(identity));
    return rc;
}


/* ---- comandos de dispositivos vinculados (fase L3) ----------------- */

static int read_text_file(const char *path, char *out, size_t cap)
{
    FILE *f = strcmp(path, "-") == 0 ? stdin : fopen(path, "rb");
    size_t len;
    if (f == NULL) return -1;
    len = fread(out, 1, cap - 1, f);
    if (f != stdin) fclose(f);
    out[len] = '\0';
    return len > 0 ? 0 : -1;
}

static const char *lite_platform(void)
{
#if defined(_WIN32)
    return "Windows";
#elif defined(__APPLE__)
    return "macOS";
#else
    return "Linux";
#endif
}

static int cmd_link_request(int argc, char **argv)
{
    static char text[NL_PAIRING_TEXT_MAX];
    static nl_pairing_request request;
    char relay_addresses[8][NL_ADDRESS_MAX + 8];
    const char *addresses[8];
    size_t address_count;
    uint8_t nonce[16];
    const char *name = "Ordenador Lite";
    int qr = 0;
    int i;
    int rc = 1;
    int64_t now = nl_now_millis();
    if (argc < 3) return 2;
    for (i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--qr") == 0) qr = 1;
        else name = argv[i];
    }
    if (open_vault(argv[2], 0) != 0) return 1;
    if (load_state(now) != 0) goto done;
    if (has_linked) {
        nl_err_printf( "este ordenador ya esta vinculado a %s\n",
                linked_card.alias);
        goto done;
    }
    address_count = my_relay_addresses(relay_addresses, addresses);
    if (nl_random_bytes(nonce, sizeof(nonce)) != 0 ||
        nl_pairing_request_create(&request, &identity, name,
                                  lite_platform(),
                                  &prekey_sets[0].bundle, addresses,
                                  address_count, now,
                                  nonce) != NL_OK ||
        nl_vault_put(&vault, "pairingNonce", nonce,
                     sizeof(nonce)) != NL_OK ||
        nl_pairing_request_to_text(&request, qr, text,
                                   sizeof(text)) != NL_OK)
        goto done;
    nl_out_puts(text);
    nl_err_printf( "solicitud valida 10 minutos: enseñala al movil "
                    "principal i luego acepta su respuesta con "
                    "link-accept\n");
    rc = 0;
done:
    client_close_vault();
    nl_wipe(&identity, sizeof(identity));
    return rc;
}

static int link_accept_text(const char *dir, const char *text_in)
{
    static char text[NL_PAIRING_RESPONSE_TEXT_MAX];
    static nl_device_cert cert;
    static nl_account_card account;
    uint8_t nonce[16];
    size_t nonce_len = 0;
    size_t i;
    int opened = 0;
    int rc = 1;
    int64_t now = nl_now_millis();
    if (text_in == NULL || strlen(text_in) >= sizeof(text)) return 1;
    memcpy(text, text_in, strlen(text_in) + 1);
    if (open_vault(dir, 0) != 0) return 1;
    if (load_state(now) != 0) goto done;
    if (has_linked) {
        nl_err_printf( "este ordenador ya esta vinculado\n");
        goto done;
    }
    if (nl_vault_get(&vault, "pairingNonce", nonce, sizeof(nonce),
                     &nonce_len) != NL_OK || nonce_len != 16) {
        nl_err_printf( "no ay una solicitud de vinculacion "
                        "pendiente: pide una con link-request\n");
        goto done;
    }
    for (i = 0; i < prekey_count && !opened; i++)
        opened = nl_pairing_response_open(text, &prekey_sets[i], nonce,
                                          now, &cert,
                                          &account) == NL_OK;
    if (!opened) {
        nl_err_printf( "la respuesta no se pudo abrir: igual es de "
                        "otra solicitud o a caducado\n");
        goto done;
    }
    if (memcmp(cert.device_key, identity.public_key, 32) != 0 ||
        !nl_device_cert_valid_at(&cert, now) ||
        memcmp(account.account_key, cert.account_key, 32) != 0) {
        nl_err_printf( "el certificado no es para este ordenador\n");
        goto done;
    }
    {
        const nl_linked_device *mine =
            nl_account_card_find(&account, identity.public_key);
        if (mine == NULL || !mine->has_cert ||
            memcmp(mine->cert.signature, cert.signature, 64) != 0) {
            nl_err_printf( "la tarjeta de cuenta no incluye este "
                            "ordenador\n");
            goto done;
        }
    }
    linked_cert = cert;
    linked_card = account;
    has_linked = 1;
    nl_vault_batch_begin(&vault);
    if (save_linked_state() != 0) goto done;
    nl_vault_delete(&vault, "pairingNonce");
    nl_vault_delete(&vault, "revokedDevice");
    if (nl_vault_batch_end(&vault) != NL_OK) goto done;
    {
        char account_id[33];
        account_id_str(account_id);
        nl_out_printf("vinculado a la cuenta %s (%s) como \"%s\"\n",
               account.alias, account_id, cert.name);
        nl_out_printf("la foto de contactos llega por sincronizacion en el "
               "proximo poll\n");
    }
    rc = 0;
done:
    client_close_vault();
    nl_wipe(&identity, sizeof(identity));
    return rc;
}


static int cmd_link_accept(int argc, char **argv)
{
    static char text[NL_PAIRING_RESPONSE_TEXT_MAX];
    if (argc < 4) return 2;
    if (read_text_file(argv[3], text, sizeof(text)) != 0) return 1;
    return link_accept_text(argv[2], text);
}

static int cmd_approve_pairing(int argc, char **argv)
{
    static char text[NL_PAIRING_TEXT_MAX];
    static char response[NL_PAIRING_RESPONSE_TEXT_MAX];
    static nl_pairing_request request;
    static nl_device_cert cert;
    static nl_account_card account;
    uint8_t device_id[16];
    uint8_t coins[128];
    nl_linked_device *device;
    int rc = 1;
    int64_t now = nl_now_millis();
    size_t i;
    if (argc < 4) return 2;
    if (read_text_file(argv[3], text, sizeof(text)) != 0) return 1;
    if (open_vault(argv[2], 0) != 0) return 1;
    if (load_state(now) != 0 || load_contacts() != 0 ||
        load_sessions(now) != 0 || load_outbox(now) != 0)
        goto done;
    if (has_linked) {
        nl_err_printf( "solo el primario puede vincular "
                        "dispositivos\n");
        goto done;
    }
    if (nl_pairing_request_from_text(&request, text, now) != NL_OK) {
        nl_err_printf( "solicitud no valida o caducada\n");
        goto done;
    }
    if (memcmp(request.bundle.identity_key, identity.public_key,
               32) == 0) {
        nl_err_printf( "esa solicitud es de este mismo aparato\n");
        goto done;
    }
    {
        char fingerprint[72];
        nl_fingerprint(request.bundle.identity_key, fingerprint);
        nl_err_printf( "vinculando \"%s\" (%s)\n%s\n", request.name,
                request.platform, fingerprint);
    }
    /* Fuera el mismo aparato si ya estaba i los caducados. */
    i = 0;
    while (i < device_registry_count) {
        if (memcmp(device_registry[i].bundle.identity_key,
                   request.bundle.identity_key, 32) == 0 ||
            !device_registry[i].has_cert ||
            !nl_device_cert_valid_at(&device_registry[i].cert, now)) {
            memmove(&device_registry[i], &device_registry[i + 1],
                    (device_registry_count - i - 1) *
                        sizeof(nl_linked_device));
            device_registry_count--;
        } else {
            i++;
        }
    }
    if (device_registry_count + 1 >= NL_MAX_DEVICES) {
        nl_err_printf( "ya ay %u dispositivos vinculados, k es el "
                        "maximo\n", NL_MAX_DEVICES - 1);
        goto done;
    }
    {
        nl_sha512_ctx ctx;
        uint8_t digest[NL_SHA512_BYTES];
        nl_sha512_init(&ctx);
        nl_sha512_update(&ctx,
                         (const uint8_t *)"NEXUS/v3/device-id", 18);
        nl_sha512_update(&ctx, request.bundle.identity_key, 32);
        nl_sha512_final(&ctx, digest);
        memcpy(device_id, digest, sizeof(device_id));
    }
    if (nl_device_cert_issue(&cert, &identity,
                             request.bundle.identity_key, device_id,
                             request.name, request.platform,
                             &request.bundle, now,
                             revocation_epoch) != NL_OK)
        goto done;
    device = &device_registry[device_registry_count];
    memset(device, 0, sizeof(*device));
    device->has_cert = 1;
    device->cert = cert;
    device->bundle = request.bundle;
    device->address_count = request.address_count;
    for (i = 0; i < request.address_count; i++)
        memcpy(device->addresses[i], request.addresses[i],
               sizeof(device->addresses[i]));
    device_registry_count++;
    if (save_devices_registry() != 0 ||
        my_account_card(&account, now) != 0)
        goto done;
    /* Foto inicial al recien vinculado i tarjeta nueba a los demas
     * aparatos mios, como Messenger.approvePairing. */
    send_sync_snapshot(device, now);
    emit_sync_account_card(now);
    flush_outbox(now);
    if (nl_random_bytes(coins, sizeof(coins)) != 0 ||
        nl_pairing_response_seal(&request, &cert, &account, coins, 0,
                                 response, sizeof(response)) != NL_OK)
        goto done;
    nl_wipe(coins, sizeof(coins));
    if (argc > 4) {
        FILE *out = fopen(argv[4], "wb");
        if (out == NULL) goto done;
        fputs(response, out);
        fputc('\n', out);
        fclose(out);
        nl_out_printf("respuesta guardada en %s\n", argv[4]);
    } else {
        nl_out_puts(response);
    }
    rc = 0;
done:
    nl_wipe(coins, sizeof(coins));
    wipe_all_sessions();
    nl_wipe(cli_outbox, sizeof(cli_outbox));
    client_close_vault();
    nl_wipe(&identity, sizeof(identity));
    return rc;
}

static int cmd_devices(int argc, char **argv)
{
    static nl_account_card account;
    size_t i;
    int rc = 1;
    int64_t now = nl_now_millis();
    if (argc < 3) return 2;
    if (open_vault(argv[2], 0) != 0) return 1;
    if (load_state(now) != 0) goto done;
    if (my_account_card(&account, now) != 0) goto done;
    nl_out_printf("cuenta %s, epoca de revocacion %lld\n", account.alias,
           (long long)account.revocation_epoch);
    for (i = 0; i < account.device_count; i++) {
        const nl_linked_device *device = &account.devices[i];
        char fingerprint[72];
        nl_fingerprint(device->bundle.identity_key, fingerprint);
        nl_out_printf("%s%s%s\n  %s\n  certificado asta %lld\n",
               device->has_cert ? device->cert.name
                                : "Móvil principal",
               memcmp(device->bundle.identity_key,
                      account.account_key, 32) == 0
                   ? " (principal)"
                   : "",
               memcmp(device->bundle.identity_key,
                      identity.public_key, 32) == 0
                   ? " (este aparato)"
                   : "",
               fingerprint,
               device->has_cert ? (long long)device->cert.expires_at
                                : 0LL);
    }
    rc = 0;
done:
    client_close_vault();
    nl_wipe(&identity, sizeof(identity));
    return rc;
}

static int cmd_revoke_device(int argc, char **argv)
{
    nl_linked_device target;
    size_t target_index = 0;
    int found = 0;
    size_t i;
    int rc = 1;
    int64_t now = nl_now_millis();
    char own_id[33];
    if (argc < 4) return 2;
    if (open_vault(argv[2], 0) != 0) return 1;
    if (load_state(now) != 0 || load_contacts() != 0 ||
        load_sessions(now) != 0 || load_outbox(now) != 0)
        goto done;
    if (has_linked) {
        nl_err_printf( "solo el primario puede revocar\n");
        goto done;
    }
    for (i = 0; i < device_registry_count; i++) {
        char key_hex[65];
        hex_encode(device_registry[i].bundle.identity_key, 32,
                   key_hex);
        if (strcmp(argv[3], device_registry[i].cert.name) == 0 ||
            id_equal_ci(argv[3], key_hex)) {
            target = device_registry[i];
            target_index = i;
            found = 1;
            break;
        }
    }
    if (!found) {
        nl_err_printf( "ese dispositivo no esta vinculado\n");
        goto done;
    }
    account_id_str(own_id);
    revocation_epoch++;
    memmove(&device_registry[target_index],
            &device_registry[target_index + 1],
            (device_registry_count - target_index - 1) *
                sizeof(nl_linked_device));
    device_registry_count--;
    /* Los k kedan reciben certificado nuebo en la epoca nueba. */
    for (i = 0; i < device_registry_count; i++) {
        nl_linked_device *device = &device_registry[i];
        if (device->has_cert)
            nl_device_cert_issue(&device->cert, &identity,
                                 device->bundle.identity_key,
                                 device->cert.device_id,
                                 device->cert.name,
                                 device->cert.platform,
                                 &device->bundle, now,
                                 revocation_epoch);
    }
    if (save_devices_registry() != 0) goto done;
    /* Ultimo aviso al revocado con la tarjeta nueba: un cliente
     * honesto se desvincula solo. Revocar corta el futuro, no
     * borra lo ya sincronizado alli. */
    {
        static nl_account_card account;
        static uint8_t body[NL_ACCOUNT_CARD_BYTES_MAX + 8];
        static uint8_t payload[NL_ACCOUNT_CARD_BYTES_MAX + 512];
        static uint8_t event[NL_ACCOUNT_CARD_BYTES_MAX + 256];
        size_t card_len = 0;
        size_t body_len = 0;
        size_t event_len = 0;
        size_t payload_len = 0;
        char wire_id[33];
        cli_session_entry *entry = NULL;
        nl_wire_writer w;
        if (my_account_card(&account, now) == 0 &&
            nl_account_card_serialize(&account, body + 8,
                                      sizeof(body) - 8,
                                      &card_len) == NL_OK) {
            nl_wire_init(&w, body, sizeof(body));
            nl_wire_field(&w, body + 8, card_len);
            if (nl_wire_finish(&w, &body_len) == NL_OK) {
                nl_wire_init(&w, event, sizeof(event));
                nl_wire_long(&w, next_sync_lamport());
                nl_wire_field(&w, identity.public_key, 32);
                nl_wire_byte(&w, 7);
                nl_wire_field(&w, body, body_len);
                if (nl_wire_finish(&w, &event_len) == NL_OK) {
                    payload[0] = 10;
                    nl_wire_init(&w, payload + 1,
                                 sizeof(payload) - 1);
                    nl_wire_field(&w, event, event_len);
                    if (nl_wire_finish(&w, &payload_len) == NL_OK &&
                        enqueue_to_device(own_id, &target, payload,
                                          1 + payload_len, 0, now,
                                          &entry, wire_id) >= 0) {
                        cli_session_entry *one[1];
                        one[0] = entry;
                        save_sessions_and_outbox(one, 1);
                    }
                }
            }
        }
    }
    emit_sync_account_card(now);
    broadcast_account_card(now);
    flush_outbox(now);
    /* Corte local: si el aviso ya salio, sesiones i cola acia el
     * revocado fuera. Si el aviso sigue en cola se conserva su
     * sesion asta k salga en un poll, k sin sesion no ay etiqueta
     * de buzon k calcular para depositarlo. */
    {
        int notice_queued = 0;
        for (i = 0; i < cli_outbox_count; i++)
            if (memcmp(cli_outbox[i].device_key,
                       target.bundle.identity_key, 32) == 0)
                notice_queued = 1;
        if (!notice_queued) {
            for (i = 0; i < CLI_MAX_SESSIONS; i++)
                if (cli_sessions[i].used &&
                    strcmp(cli_sessions[i].contact_id, own_id) == 0 &&
                    memcmp(cli_sessions[i].device_key,
                           target.bundle.identity_key, 32) == 0) {
                    char key_name[64];
                    snprintf(key_name, sizeof(key_name), "session/%s",
                             cli_sessions[i].hex);
                    nl_vault_delete(&vault, key_name);
                    remove_session_entry(&cli_sessions[i]);
                }
        }
    }
    nl_out_printf("dispositivo \"%s\" revocado, epoca de revocacion %lld\n",
           target.cert.name, (long long)revocation_epoch);
    rc = 0;
done:
    wipe_all_sessions();
    nl_wipe(cli_outbox, sizeof(cli_outbox));
    client_close_vault();
    nl_wipe(&identity, sizeof(identity));
    return rc;
}

static int cmd_renew_certificates(int argc, char **argv)
{
    int force = argc > 3 && strcmp(argv[3], "--force") == 0;
    int renewed;
    int rc = 1;
    int64_t now = nl_now_millis();
    if (argc < 3) return 2;
    if (open_vault(argv[2], 0) != 0) return 1;
    if (load_state(now) != 0 || load_contacts() != 0 ||
        load_sessions(now) != 0 || load_outbox(now) != 0)
        goto done;
    if (has_linked) {
        nl_err_printf( "solo el primario renueva certificados; el "
                        "vinculado adopta el suyo al recibir la "
                        "tarjeta por sincronizacion\n");
        goto done;
    }
    renewed = renew_certificates(force, now);
    if (renewed < 0) goto done;
    flush_outbox(now);
    nl_out_printf("certificados renovados: %d\n", renewed);
    rc = 0;
done:
    wipe_all_sessions();
    nl_wipe(cli_outbox, sizeof(cli_outbox));
    client_close_vault();
    nl_wipe(&identity, sizeof(identity));
    return rc;
}

static int cmd_sync_request(int argc, char **argv)
{
    int rc = 1;
    int64_t now = nl_now_millis();
    if (argc < 3) return 2;
    if (open_vault(argv[2], 0) != 0) return 1;
    if (load_state(now) != 0 || load_contacts() != 0 ||
        load_sessions(now) != 0 || load_outbox(now) != 0)
        goto done;
    if (!has_linked) {
        nl_err_printf( "este aparato no esta vinculado: la foto "
                        "la pide el vinculado al primario\n");
        goto done;
    }
    if (emit_sync_event(6, NULL, 0, now) < 0) goto done;
    flush_outbox(now);
    nl_out_printf("foto de sincronizacion pedida al primario\n");
    rc = 0;
done:
    wipe_all_sessions();
    nl_wipe(cli_outbox, sizeof(cli_outbox));
    client_close_vault();
    nl_wipe(&identity, sizeof(identity));
    return rc;
}

int nl_cli_main(int argc, char **argv)
{
    if (argc < 2) {
        nl_err_printf(
                "uso: nexus-lite init|card|whoami|add-contact|contacts|link-request|link-accept|approve-pairing|devices|revoke-device|renew-certificates|sync-request|"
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
    if (strcmp(argv[1], "link-request") == 0)
        return cmd_link_request(argc, argv);
    if (strcmp(argv[1], "link-accept") == 0)
        return cmd_link_accept(argc, argv);
    if (strcmp(argv[1], "approve-pairing") == 0)
        return cmd_approve_pairing(argc, argv);
    if (strcmp(argv[1], "devices") == 0) return cmd_devices(argc, argv);
    if (strcmp(argv[1], "revoke-device") == 0)
        return cmd_revoke_device(argc, argv);
    if (strcmp(argv[1], "renew-certificates") == 0)
        return cmd_renew_certificates(argc, argv);
    if (strcmp(argv[1], "sync-request") == 0)
        return cmd_sync_request(argc, argv);
    if (strcmp(argv[1], "inbox-tag") == 0) return cmd_inbox_tag(argc, argv);
    if (strcmp(argv[1], "claim-pub") == 0) return cmd_claim_pub(argc, argv);
    if (strcmp(argv[1], "relay-put") == 0) return cmd_relay_put(argc, argv);
    if (strcmp(argv[1], "relay-poll") == 0) return cmd_relay_poll(argc, argv);
    nl_err_printf( "comando desconocido: %s\n", argv[1]);
    return 2;
}


/* ---- API para la GUI (L4) --------------------------------------- */

int nl_client_unlock(const char *dir)
{
    if (dir == NULL || strlen(dir) >= sizeof(client_session_dir))
        return 1;
    if (client_session_open) {
        if (strcmp(dir, client_session_dir) == 0) return 0;
        nl_client_lock();
    }
    if (open_vault(dir, 0) != 0) return 1;
    if (load_state(nl_now_millis()) != 0) {
        nl_vault_close(&vault);
        nl_wipe(&identity, sizeof(identity));
        return 1;
    }
    memcpy(client_session_dir, dir, strlen(dir) + 1);
    client_session_open = 1;
    return 0;
}

int nl_client_unlocked(void)
{
    return client_session_open;
}

void nl_client_lock(void)
{
    client_session_open = 0;
    client_session_dir[0] = '\0';
    wipe_all_sessions();
    wipe_outbox();
    nl_wipe(cli_contacts, sizeof(cli_contacts));
    cli_contact_count = 0;
    nl_wipe(prekey_sets, sizeof(prekey_sets));
    prekey_count = 0;
    nl_wipe(&linked_cert, sizeof(linked_cert));
    nl_wipe(&linked_card, sizeof(linked_card));
    nl_wipe(device_registry, sizeof(device_registry));
    device_registry_count = 0;
    has_linked = 0;
    nl_vault_close(&vault);
    nl_wipe(&identity, sizeof(identity));
    nl_client_set_password(NULL);
}

int nl_client_contacts(char aliases[][NL_CLIENT_ALIAS_MAX + 1],
                       char ids[][33], size_t max, size_t *count)
{
    size_t i;
    size_t n;
    if (!client_session_open || aliases == NULL || ids == NULL ||
        count == NULL)
        return 1;
    if (load_contacts() != 0) return 1;
    n = cli_contact_count < max ? cli_contact_count : max;
    for (i = 0; i < n; i++) {
        memcpy(aliases[i], cli_contacts[i].alias,
               sizeof(aliases[i]));
        memcpy(ids[i], cli_contacts[i].id, sizeof(ids[i]));
    }
    *count = n;
    return 0;
}

int nl_client_add_contact_text(const char *dir, const char *text,
                               int allow_private)
{
    return add_contact_text(dir, text, allow_private);
}

int nl_client_link_accept_text(const char *dir, const char *text)
{
    return link_accept_text(dir, text);
}
