/* SPDX-License-Identifier: CC0-1.0
 * Vault Lite: formato del desktop JVM, KDF calibrado con suelo.
 * Sin hilos ni malloc; el plano vive en el pool fijo de la
 * estructura i cada commit reescribe el archivo entero de forma
 * atomica, igual k Vault.kt. */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#endif
#endif
#include "nexus_lite/vault.h"
#include "nexus_lite/relay.h"
#include "nexus_lite/wire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <direct.h>
#include <io.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

#define GEN_KEY "vaultGen"

nl_status nl_pbkdf2_sha512_64(uint8_t out[NL_MASTER_KEY_BYTES],
                              const uint8_t *password, size_t password_len,
                              const uint8_t *salt, size_t salt_len,
                              uint32_t iterations)
{
    static uint8_t block[NL_VAULT_SALT_BYTES + 4];
    uint8_t u[NL_SHA512_BYTES];
    uint32_t i;
    size_t j;
    if (out == NULL || password == NULL || password_len == 0 ||
        salt == NULL || salt_len == 0 || salt_len > NL_VAULT_SALT_BYTES ||
        iterations == 0)
        return NL_ERR_INVALID;
    memcpy(block, salt, salt_len);
    block[salt_len] = 0;
    block[salt_len + 1] = 0;
    block[salt_len + 2] = 0;
    block[salt_len + 3] = 1; /* bloque 1, big endian */
    if (nl_hmac_sha512(u, password, password_len, block, salt_len + 4) != NL_OK)
        return NL_ERR_INVALID;
    memcpy(out, u, NL_MASTER_KEY_BYTES);
    for (i = 1; i < iterations; i++) {
        if (nl_hmac_sha512(u, password, password_len, u, sizeof(u)) != NL_OK) {
            nl_wipe(out, NL_MASTER_KEY_BYTES);
            nl_wipe(u, sizeof(u));
            return NL_ERR_INVALID;
        }
        for (j = 0; j < NL_MASTER_KEY_BYTES; j++) out[j] ^= u[j];
    }
    nl_wipe(u, sizeof(u));
    nl_wipe(block, sizeof(block));
    return NL_OK;
}

uint32_t nl_kdf_calibrate(uint32_t target_millis, uint32_t floor_iterations,
                          uint32_t ceiling_iterations)
{
    static const uint8_t password[] = "calibrando-el-kdf-de-nexus-lite";
    static const uint8_t salt[NL_VAULT_SALT_BYTES] = {0};
    uint8_t out[NL_MASTER_KEY_BYTES];
    const uint32_t probe = 5000;
    clock_t start;
    clock_t elapsed;
    double millis;
    double wanted;
    if (target_millis == 0) target_millis = NL_KDF_TARGET_MILLIS;
    if (floor_iterations == 0) floor_iterations = NL_KDF_FLOOR_ITERATIONS;
    if (ceiling_iterations < floor_iterations)
        ceiling_iterations = floor_iterations;
    start = clock();
    if (nl_pbkdf2_sha512_64(out, password, sizeof(password) - 1,
                            salt, sizeof(salt), probe) != NL_OK)
        return floor_iterations;
    elapsed = clock() - start;
    nl_wipe(out, sizeof(out));
    millis = (double)elapsed * 1000.0 / (double)CLOCKS_PER_SEC;
    if (millis < 1.0) millis = 1.0;
    wanted = (double)probe * (double)target_millis / millis;
    if (wanted <= (double)floor_iterations) return floor_iterations;
    if (wanted >= (double)ceiling_iterations) return ceiling_iterations;
    return (uint32_t)wanted;
}

static int join_path(char *out, size_t cap, const char *dir, const char *name)
{
    size_t dir_len = strlen(dir);
    size_t name_len = strlen(name);
    if (dir_len + 1 + name_len + 1 > cap) return -1;
    memcpy(out, dir, dir_len);
    out[dir_len] = '/';
    memcpy(out + dir_len + 1, name, name_len + 1);
    return 0;
}

static int make_dir(const char *dir)
{
#ifdef _WIN32
    return _mkdir(dir) == 0 ? 0 : -1;
#else
    return mkdir(dir, 0700) == 0 ? 0 : -1;
#endif
}

static int file_exists(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL) return 0;
    fclose(f);
    return 1;
}

static int read_file(const char *path, uint8_t *buf, size_t cap, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    size_t n;
    if (f == NULL) return -1;
    n = fread(buf, 1, cap, f);
    if (fgetc(f) != EOF) { /* mas grande k el techo: no es nuestro */
        fclose(f);
        return -1;
    }
    fclose(f);
    *out_len = n;
    return 0;
}

static int write_file_sync(const char *path, const uint8_t *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    int rc = -1;
    if (f == NULL) return -1;
    if (len == 0 || fwrite(data, 1, len, f) == len) {
        if (fflush(f) == 0) {
#ifdef _WIN32
            rc = _commit(_fileno(f)) == 0 ? 0 : -1;
#else
            rc = fsync(fileno(f)) == 0 ? 0 : -1;
#endif
        }
    }
    if (fclose(f) != 0) rc = -1;
    return rc;
}

static int move_over(const char *temp, const char *target)
{
#ifdef _WIN32
    return MoveFileExA(temp, target,
                       MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
               ? 0 : -1;
#else
    return rename(temp, target) == 0 ? 0 : -1;
#endif
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static nl_status read_sidecar(const char *path, uint32_t *iterations,
                              uint8_t salt[NL_VAULT_SALT_BYTES])
{
    char text[128];
    size_t len = 0;
    char *colon;
    long value;
    size_t i;
    if (read_file(path, (uint8_t *)text, sizeof(text) - 1, &len) != 0)
        return NL_ERR_INVALID;
    text[len] = '\0';
    while (len > 0 && (text[len - 1] == '\n' || text[len - 1] == '\r' ||
                       text[len - 1] == ' ' || text[len - 1] == '\t'))
        text[--len] = '\0';
    colon = strchr(text, ':');
    if (colon == NULL) return NL_ERR_INVALID;
    *colon = '\0';
    value = strtol(text, NULL, 10);
    if (value < (long)NL_KDF_FLOOR_ITERATIONS ||
        value > (long)NL_KDF_CEILING_ITERATIONS)
        return NL_ERR_INVALID; /* parametros debiles: no se abre */
    if (strlen(colon + 1) != NL_VAULT_SALT_BYTES * 2) return NL_ERR_INVALID;
    for (i = 0; i < NL_VAULT_SALT_BYTES; i++) {
        int hi = hex_value(colon[1 + i * 2]);
        int lo = hex_value(colon[2 + i * 2]);
        if (hi < 0 || lo < 0) return NL_ERR_INVALID;
        salt[i] = (uint8_t)((hi << 4) | lo);
    }
    *iterations = (uint32_t)value;
    return NL_OK;
}

static nl_status write_sidecar(const char *path, uint32_t iterations,
                               const uint8_t salt[NL_VAULT_SALT_BYTES])
{
    static const char digits[] = "0123456789abcdef";
    char text[128];
    int at = snprintf(text, sizeof(text), "%lu:",
                      (unsigned long)iterations);
    size_t i;
    if (at < 0 || (size_t)at + NL_VAULT_SALT_BYTES * 2 + 1 > sizeof(text))
        return NL_ERR_INVALID;
    for (i = 0; i < NL_VAULT_SALT_BYTES; i++) {
        text[at++] = digits[salt[i] >> 4];
        text[at++] = digits[salt[i] & 15];
    }
    text[at] = '\0';
    return write_file_sync(path, (const uint8_t *)text, (size_t)at) == 0
               ? NL_OK : NL_ERR_INVALID;
}

static void vault_key_aad(const nl_vault *vault,
                          uint8_t key[NL_KALYNA_KEY_BYTES],
                          uint8_t aad[NL_SHA512_BYTES])
{
    (void)nl_hkdf_sha512(key, NL_KALYNA_KEY_BYTES,
                         vault->master_key, NL_MASTER_KEY_BYTES,
                         NULL, 0,
                         (const uint8_t *)"NEXUS/v1/vault", 14);
    (void)nl_sha512(aad, (const uint8_t *)"NEXUS/v1/vault-aad", 18);
}

static nl_status load_plain(nl_vault *vault, const uint8_t *plain, size_t len)
{
    static nl_wire_field_view fields[NL_VAULT_MAX_ENTRIES * 2];
    size_t count = 0;
    size_t i;
    if (nl_wire_split(plain, len, fields, NL_VAULT_MAX_ENTRIES * 2,
                      NL_VAULT_VALUE_MAX, &count) != NL_OK ||
        count % 2 != 0)
        return NL_ERR_AUTH;
    vault->count = 0;
    vault->pool_len = 0;
    for (i = 0; i < count; i += 2) {
        nl_vault_entry *entry;
        if (fields[i].len == 0 || fields[i].len > NL_VAULT_NAME_MAX)
            return NL_ERR_AUTH;
        if (vault->pool_len + fields[i + 1].len > NL_VAULT_PLAIN_MAX)
            return NL_ERR_AUTH;
        entry = &vault->entries[vault->count++];
        memcpy(entry->name, fields[i].data, fields[i].len);
        entry->name[fields[i].len] = '\0';
        entry->offset = vault->pool_len;
        entry->len = fields[i + 1].len;
        memcpy(vault->pool + vault->pool_len, fields[i + 1].data,
               fields[i + 1].len);
        vault->pool_len += fields[i + 1].len;
    }
    return NL_OK;
}

static nl_vault_entry *find_entry(nl_vault *vault, const char *name)
{
    size_t i;
    for (i = 0; i < vault->count; i++) {
        if (strcmp(vault->entries[i].name, name) == 0)
            return &vault->entries[i];
    }
    return NULL;
}

static const nl_vault_entry *find_entry_const(const nl_vault *vault,
                                              const char *name)
{
    size_t i;
    for (i = 0; i < vault->count; i++) {
        if (strcmp(vault->entries[i].name, name) == 0)
            return &vault->entries[i];
    }
    return NULL;
}

int64_t nl_vault_generation(const nl_vault *vault)
{
    const nl_vault_entry *entry = find_entry_const(vault, GEN_KEY);
    if (entry == NULL || entry->len != 8) return 0;
    return nl_wire_to_long(vault->pool + entry->offset);
}

static nl_status set_entry(nl_vault *vault, const char *name,
                           const uint8_t *value, size_t value_len)
{
    nl_vault_entry *entry = find_entry(vault, name);
    size_t name_len = strlen(name);
    if (name_len == 0 || name_len > NL_VAULT_NAME_MAX ||
        value_len > NL_VAULT_VALUE_MAX || (value == NULL && value_len > 0))
        return NL_ERR_INVALID;
    if (entry == NULL) {
        if (vault->count >= NL_VAULT_MAX_ENTRIES) return NL_ERR_INVALID;
        entry = &vault->entries[vault->count];
        memcpy(entry->name, name, name_len + 1);
        entry->offset = vault->pool_len;
        entry->len = 0;
        vault->count++;
    }
    if (value_len <= entry->len) {
        /* Cabe en su hueco: se sobreescribe i se limpia la cola. */
        if (value_len > 0)
            memcpy(vault->pool + entry->offset, value, value_len);
        if (entry->len > value_len)
            nl_wipe(vault->pool + entry->offset + value_len,
                    entry->len - value_len);
        entry->len = value_len;
        return NL_OK;
    }
    if (vault->pool_len + value_len > NL_VAULT_PLAIN_MAX)
        return NL_ERR_INVALID;
    /* Crece: va al final del pool i el hueco viejo se limpia. El pool
     * se compacta al cargar; entre commits puede sobrar hueco muerto,
     * acotado por el techo de 256 KiB. */
    nl_wipe(vault->pool + entry->offset, entry->len);
    entry->offset = vault->pool_len;
    entry->len = value_len;
    memcpy(vault->pool + vault->pool_len, value, value_len);
    vault->pool_len += value_len;
    return NL_OK;
}

static nl_status commit(nl_vault *vault)
{
    static uint8_t plain[NL_VAULT_PLAIN_MAX + NL_VAULT_MAX_ENTRIES * 128];
    static uint8_t sealed[sizeof(plain) + 256];
    uint8_t key[NL_KALYNA_KEY_BYTES];
    uint8_t aad[NL_SHA512_BYTES];
    uint8_t nonce[NL_KALYNA_NONCE_BYTES];
    uint8_t random_suffix[8];
    uint8_t gen_bytes[8];
    nl_wire_writer writer;
    size_t plain_len = 0;
    size_t sealed_len = 0;
    size_t i;
    char target[NL_VAULT_DIR_MAX + 32];
    char temp[NL_VAULT_DIR_MAX + 64];
    int at;
    nl_status status;

    if (vault->batch_depth > 0) {
        vault->dirty = 1;
        return NL_OK;
    }
    vault->dirty = 0;
    nl_wire_long_bytes(nl_vault_generation(vault) + 1, gen_bytes);
    status = set_entry(vault, GEN_KEY, gen_bytes, sizeof(gen_bytes));
    if (status != NL_OK) return status;

    nl_wire_init(&writer, plain, sizeof(plain));
    for (i = 0; i < vault->count; i++) {
        nl_wire_text(&writer, vault->entries[i].name);
        nl_wire_field(&writer, vault->pool + vault->entries[i].offset,
                      vault->entries[i].len);
    }
    status = nl_wire_finish(&writer, &plain_len);
    if (status != NL_OK) goto done;
    if (nl_random_bytes(nonce, sizeof(nonce)) != 0 ||
        nl_random_bytes(random_suffix, sizeof(random_suffix)) != 0) {
        status = NL_ERR_INVALID;
        goto done;
    }
    vault_key_aad(vault, key, aad);
    memcpy(sealed, nonce, sizeof(nonce));
    status = nl_kalyna512_kgcm_encrypt(
        sealed + sizeof(nonce), sizeof(sealed) - sizeof(nonce), &sealed_len,
        key, nonce, aad, sizeof(aad), plain, plain_len);
    nl_wipe(key, sizeof(key));
    if (status != NL_OK) goto done;
    sealed_len += sizeof(nonce);

    if (join_path(target, sizeof(target), vault->dir, "nexus.vault") != 0) {
        status = NL_ERR_INVALID;
        goto done;
    }
    at = snprintf(temp, sizeof(temp), "%s.tmp-", target);
    if (at < 0 || (size_t)at + 17 > sizeof(temp)) {
        status = NL_ERR_INVALID;
        goto done;
    }
    for (i = 0; i < sizeof(random_suffix); i++) {
        static const char digits[] = "0123456789abcdef";
        temp[at++] = digits[random_suffix[i] >> 4];
        temp[at++] = digits[random_suffix[i] & 15];
    }
    temp[at] = '\0';
    if (write_file_sync(temp, sealed, sealed_len) != 0 ||
        move_over(temp, target) != 0) {
        remove(temp);
        status = NL_ERR_INVALID;
        goto done;
    }
    status = NL_OK;
done:
    nl_wipe(plain, sizeof(plain));
    nl_wipe(sealed, sizeof(sealed));
    return status;
}

nl_status nl_vault_open(nl_vault *vault, const char *dir,
                        const uint8_t *password, size_t password_len,
                        int create, uint32_t iterations_override)
{
    char vault_path[NL_VAULT_DIR_MAX + 32];
    char salt_path[NL_VAULT_DIR_MAX + 32];
    uint8_t salt[NL_VAULT_SALT_BYTES];
    uint32_t iterations = 0;
    int have_vault;
    int have_salt;

    if (vault == NULL || dir == NULL || dir[0] == '\0' ||
        strlen(dir) > NL_VAULT_DIR_MAX || password == NULL ||
        password_len == 0)
        return NL_ERR_INVALID;
    memset(vault, 0, sizeof(*vault));
    memcpy(vault->dir, dir, strlen(dir) + 1);
    if (join_path(vault_path, sizeof(vault_path), dir, "nexus.vault") != 0 ||
        join_path(salt_path, sizeof(salt_path), dir, "vault.salt") != 0)
        return NL_ERR_INVALID;
    have_vault = file_exists(vault_path);
    have_salt = file_exists(salt_path);

    if (!have_vault && !have_salt) {
        if (!create) return NL_ERR_INVALID;
        (void)make_dir(dir); /* si ya existe, da igual */
        if (nl_random_bytes(salt, sizeof(salt)) != 0) return NL_ERR_INVALID;
        iterations = iterations_override != 0
                         ? iterations_override
                         : nl_kdf_calibrate(NL_KDF_TARGET_MILLIS,
                                            NL_KDF_FLOOR_ITERATIONS,
                                            NL_KDF_CEILING_ITERATIONS);
        if (iterations < NL_KDF_FLOOR_ITERATIONS ||
            iterations > NL_KDF_CEILING_ITERATIONS)
            return NL_ERR_INVALID;
        if (write_sidecar(salt_path, iterations, salt) != NL_OK)
            return NL_ERR_INVALID;
    } else if (have_salt) {
        if (read_sidecar(salt_path, &iterations, salt) != NL_OK)
            return NL_ERR_INVALID;
    } else {
        return NL_ERR_INVALID; /* vault sin sidecar: no se adivina */
    }
    vault->iterations = iterations;
    if (nl_pbkdf2_sha512_64(vault->master_key, password, password_len,
                            salt, sizeof(salt), iterations) != NL_OK)
        return NL_ERR_INVALID;
    nl_wipe(salt, sizeof(salt));

    if (have_vault) {
        static uint8_t raw[NL_VAULT_PLAIN_MAX + 4096];
        static uint8_t plain[NL_VAULT_PLAIN_MAX + 4096];
        uint8_t key[NL_KALYNA_KEY_BYTES];
        uint8_t aad[NL_SHA512_BYTES];
        size_t raw_len = 0;
        size_t plain_len = 0;
        nl_status status;
        if (read_file(vault_path, raw, sizeof(raw), &raw_len) != 0 ||
            raw_len < NL_KALYNA_NONCE_BYTES + 128) {
            nl_vault_close(vault);
            return NL_ERR_AUTH;
        }
        vault_key_aad(vault, key, aad);
        status = nl_kalyna512_kgcm_decrypt(
            plain, sizeof(plain), &plain_len, key, raw, aad, sizeof(aad),
            raw + NL_KALYNA_NONCE_BYTES, raw_len - NL_KALYNA_NONCE_BYTES);
        nl_wipe(key, sizeof(key));
        if (status == NL_OK) status = load_plain(vault, plain, plain_len);
        nl_wipe(raw, sizeof(raw));
        nl_wipe(plain, sizeof(plain));
        if (status != NL_OK) {
            nl_vault_close(vault);
            return NL_ERR_AUTH;
        }
    } else {
        /* Nuevo: primer commit deja el archivo creado i cerrado. */
        nl_status status = commit(vault);
        if (status != NL_OK) {
            nl_vault_close(vault);
            return status;
        }
    }
    return NL_OK;
}

void nl_vault_close(nl_vault *vault)
{
    if (vault == NULL) return;
    nl_wipe(vault, sizeof(*vault));
}

nl_status nl_vault_get(const nl_vault *vault, const char *name,
                       uint8_t *out, size_t out_cap, size_t *out_len)
{
    const nl_vault_entry *entry;
    if (vault == NULL || name == NULL) return NL_ERR_INVALID;
    entry = find_entry_const(vault, name);
    if (entry == NULL) return NL_ERR_INVALID;
    if (out_len != NULL) *out_len = entry->len;
    if (out == NULL) return NL_OK;
    if (out_cap < entry->len) return NL_ERR_INVALID;
    memcpy(out, vault->pool + entry->offset, entry->len);
    return NL_OK;
}

int nl_vault_has(const nl_vault *vault, const char *name)
{
    return vault != NULL && name != NULL &&
           find_entry_const(vault, name) != NULL;
}

nl_status nl_vault_put(nl_vault *vault, const char *name,
                       const uint8_t *value, size_t value_len)
{
    nl_status status;
    if (vault == NULL || name == NULL) return NL_ERR_INVALID;
    status = set_entry(vault, name, value, value_len);
    if (status != NL_OK) return status;
    return commit(vault);
}

nl_status nl_vault_delete(nl_vault *vault, const char *name)
{
    size_t i;
    if (vault == NULL || name == NULL) return NL_ERR_INVALID;
    for (i = 0; i < vault->count; i++) {
        if (strcmp(vault->entries[i].name, name) == 0) {
            nl_wipe(vault->pool + vault->entries[i].offset,
                    vault->entries[i].len);
            memmove(&vault->entries[i], &vault->entries[i + 1],
                    (vault->count - i - 1) * sizeof(nl_vault_entry));
            vault->count--;
            return commit(vault);
        }
    }
    return NL_OK;
}

void nl_vault_batch_begin(nl_vault *vault)
{
    if (vault != NULL) vault->batch_depth++;
}

nl_status nl_vault_batch_end(nl_vault *vault)
{
    if (vault == NULL || vault->batch_depth <= 0) return NL_ERR_INVALID;
    vault->batch_depth--;
    if (vault->batch_depth == 0 && vault->dirty) return commit(vault);
    return NL_OK;
}

const char *nl_vault_name_at(const nl_vault *vault, size_t index)
{
    if (vault == NULL || index >= vault->count) return NULL;
    return vault->entries[index].name;
}

size_t nl_vault_count(const nl_vault *vault)
{
    return vault == NULL ? 0 : vault->count;
}
