/* SPDX-License-Identifier: CC0-1.0
 * Cliente Lite compartido (fase L4): toda la logica k asta L3
 * bibia en tools/nexus_lite.c (vault, contactos, sesiones,
 * send/poll, vinculado) pasa a src/client.c i la usan la CLI i
 * la GUI FLTK sin duplicar protocolo. La salida de los comandos
 * ba por un sink: por defecto stdout/stderr como siempre, i la
 * GUI pone el suyo para enseñarla en la ventana. La contraseña
 * se puede inyectar en memoria (GUI) sin pasar por argv ni por
 * el entorno; se limpia con nl_client_set_password(NULL) o al
 * bloquear. Sin hilos ni asignacion dinamica, como el resto. */
#ifndef NEXUS_LITE_CLIENT_H
#define NEXUS_LITE_CLIENT_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Recibe trozos de salida ya formateados. is_error distingue
 * stderr (avisos i errores) de stdout (mensajes, tarjetas). */
typedef void (*nl_client_sink_fn)(void *ctx, const char *text,
                                  size_t len, int is_error);

/* NULL vuelve a stdout/stderr. */
void nl_client_set_sink(nl_client_sink_fn fn, void *ctx);

/* Contraseña en memoria para abrir el vault sin terminal.
 * NULL la borra de memoria. Nunca se imprime. */
void nl_client_set_password(const char *password);

/* La CLI de siempre, con los mismos comandos i codigos. */
int nl_cli_main(int argc, char **argv);

/* Desbloqueo para la GUI: abre el vault una vez (el KDF se paga
 * aki i no en cada poll) i lo deja abierto asta nl_client_lock.
 * Los comandos nl_cli_main sobre el mismo dir reusan ese vault
 * abierto; sobre otro dir no, k seria mezclar cuentas. */
int nl_client_unlock(const char *dir);
int nl_client_unlocked(void);
void nl_client_lock(void);

/* Contactos cargados del vault desbloqueado, para la lista de
 * la GUI. alias de asta 64 bytes i id de 32 hex, maximo los
 * 32 contactos de Lite. Devuelve 0 i deja el numero en count. */
#define NL_CLIENT_MAX_CONTACTS 32u
#define NL_CLIENT_ALIAS_MAX 64u
int nl_client_contacts(char aliases[][NL_CLIENT_ALIAS_MAX + 1],
                       char ids[][33], size_t max, size_t *count);

/* Pegar texto sin archivo temporal: tarjeta de contacto i
 * respuesta de vinculacion tal cual llegan de la GUI. */
int nl_client_add_contact_text(const char *dir, const char *text,
                               int allow_private);
int nl_client_link_accept_text(const char *dir, const char *text);

#ifdef __cplusplus
}
#endif

#endif /* NEXUS_LITE_CLIENT_H */
