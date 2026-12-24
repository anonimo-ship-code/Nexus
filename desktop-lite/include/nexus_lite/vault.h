/* SPDX-License-Identifier: CC0-1.0
 * Vault Lite (fase L2b1): el mismo formato k el desktop JVM
 * (DesktopEngine.kt + Vault.kt), para k una carpeta creada en el
 * Pentium III se abra en el PC actual i al reves:
 *  - vault.salt: "<iteraciones>:<salt hex de 32 bytes>".
 *  - master key de 64 bytes = PBKDF2-HMAC-SHA512(contraseña, salt).
 *  - nexus.vault = nonce(64) || Kalyna-512-KGCM con clave
 *    HKDF(master, info "NEXUS/v1/vault") i AAD SHA-512 de
 *    "NEXUS/v1/vault-aad"; dentro, el mapa nombre->bytes en Wire,
 *    con su contador vaultGen monotono.
 * La contraseña va en bytes tal cual (UTF-8 de la terminal); para
 * abrir el mismo vault en el desktop JVM conviene ASCII, k es lo k
 * PBEKeySpec trata igual en todas partes.
 *
 * KDF calibrado al crear: se mide esta maquina i se elijen las
 * iteraciones para tardar unos 2,5 s, con suelo 100.000 (el minimo
 * k el desktop JVM acepta sin negarse) i techo 600.000 (lo k usa el
 * desktop JVM). En un Pentium III el suelo manda i desbloquear
 * tardara mas de 2,5 s: es el compromiso documentado, no se baja el
 * suelo por k una contraseña debil con KDF debil es un vault debil
 * para kien copie la carpeta i la ataque sin conexion.
 *
 * Sin hilos ni asignacion dinamica: el vault vive en una estructura
 * fija k pone el ke llama (estatica en la CLI). Techos: 128 entradas,
 * nombre de 96 bytes, valor de 32 KiB, plano total de 256 KiB. */
#ifndef NEXUS_LITE_VAULT_H
#define NEXUS_LITE_VAULT_H

#include <stddef.h>
#include <stdint.h>
#include "nexus_lite/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NL_VAULT_MAX_ENTRIES 128u
#define NL_VAULT_NAME_MAX 96u
#define NL_VAULT_VALUE_MAX (32u * 1024u)
#define NL_VAULT_PLAIN_MAX (256u * 1024u)
#define NL_VAULT_DIR_MAX 512u
#define NL_KDF_FLOOR_ITERATIONS 100000u
#define NL_KDF_CEILING_ITERATIONS 600000u
#define NL_KDF_TARGET_MILLIS 2500u
#define NL_MASTER_KEY_BYTES 64u
#define NL_VAULT_SALT_BYTES 32u

typedef struct {
    char name[NL_VAULT_NAME_MAX + 1];
    size_t offset;
    size_t len;
} nl_vault_entry;

typedef struct {
    char dir[NL_VAULT_DIR_MAX + 1];
    uint8_t master_key[NL_MASTER_KEY_BYTES];
    uint32_t iterations;
    size_t count;
    int batch_depth;
    int dirty;
    nl_vault_entry entries[NL_VAULT_MAX_ENTRIES];
    uint8_t pool[NL_VAULT_PLAIN_MAX];
    size_t pool_len;
} nl_vault;

/* PBKDF2-HMAC-SHA512, salida de 64 bytes (un bloque). */
nl_status nl_pbkdf2_sha512_64(uint8_t out[NL_MASTER_KEY_BYTES],
                              const uint8_t *password, size_t password_len,
                              const uint8_t *salt, size_t salt_len,
                              uint32_t iterations);

/* Mide esta maquina i debuelve iteraciones para target_millis,
 * acotadas a [floor, ceiling]. Solo mide: no guarda nada. */
uint32_t nl_kdf_calibrate(uint32_t target_millis, uint32_t floor_iterations,
                          uint32_t ceiling_iterations);

/* Abre el vault de dir. Si no existe i create es 1, lo crea (con
 * iterations_override 0 se calibra; si no, se usa ese valor, k tiene
 * k estar entre el suelo i el techo). Si existe, las iteraciones
 * salen del sidecar i override se ignora. Contraseña mala o archivo
 * manipulado: NL_ERR_AUTH. */
nl_status nl_vault_open(nl_vault *vault, const char *dir,
                        const uint8_t *password, size_t password_len,
                        int create, uint32_t iterations_override);

/* Cierra i limpia la master key i el plano de memoria. */
void nl_vault_close(nl_vault *vault);

/* Copia el valor a out. NL_ERR_INVALID si no existe o no cabe. */
nl_status nl_vault_get(const nl_vault *vault, const char *name,
                       uint8_t *out, size_t out_cap, size_t *out_len);
int nl_vault_has(const nl_vault *vault, const char *name);

/* Guarda i hace commit atomico (temporal unico + rename), salvo
 * dentro de un batch. */
nl_status nl_vault_put(nl_vault *vault, const char *name,
                       const uint8_t *value, size_t value_len);
nl_status nl_vault_delete(nl_vault *vault, const char *name);
void nl_vault_batch_begin(nl_vault *vault);
nl_status nl_vault_batch_end(nl_vault *vault);

/* Nombre de la entrada i-esima (para listar contactos i demas). */
const char *nl_vault_name_at(const nl_vault *vault, size_t index);
size_t nl_vault_count(const nl_vault *vault);
int64_t nl_vault_generation(const nl_vault *vault);

#ifdef __cplusplus
}
#endif

#endif /* NEXUS_LITE_VAULT_H */
