/* SPDX-License-Identifier: CC0-1.0
 * Test de la API cliente L4 sin ventana: sink k captura la
 * salida, contraseña inyectada, crear identidad por la CLI,
 * desbloquear una vez, contactos vacios, bloquear i k una
 * contraseña mala no abra. La GUI usa esta misma API. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nexus_lite/client.h"

static char captured[8192];
static size_t captured_len;

static void sink(void *ctx, const char *text, size_t len, int is_error)
{
    (void)ctx;
    (void)is_error;
    if (captured_len + len >= sizeof(captured)) return;
    memcpy(captured + captured_len, text, len);
    captured_len += len;
    captured[captured_len] = '\0';
}

static int check(int condition, const char *what)
{
    if (!condition) fprintf(stderr, "FALLO: %s\n", what);
    return condition ? 0 : 1;
}

int main(void)
{
    const char *dir = "test-client-vault";
    char *init_argv[] = {"nexus-lite", "init", (char *)dir, "GuiTest",
                         "relay:relay.example:47110", NULL};
    char *whoami_argv[] = {"nexus-lite", "whoami", (char *)dir, NULL};
    static char aliases[NL_CLIENT_MAX_CONTACTS][NL_CLIENT_ALIAS_MAX + 1];
    static char ids[NL_CLIENT_MAX_CONTACTS][33];
    size_t count = 999;
    int fails = 0;

    nl_client_set_sink(sink, NULL);
    nl_client_set_password("contrasena-larga-de-test");
    /* En una segunda pasada del test el vault ya existe i el
     * init falla a proposito: vale con k se pueda desbloquear. */
    if (nl_cli_main(5, init_argv) == 0)
        fails += check(strstr(captured, "identidad creada") != NULL,
                       "sink captura la salida de init");
    fails += check(nl_client_unlock(dir) == 0, "desbloquear");
    fails += check(nl_client_unlocked() == 1, "queda desbloqueado");
    fails += check(nl_cli_main(3, whoami_argv) == 0,
                   "whoami reusa el vault abierto");
    fails += check(strstr(captured, "GuiTest") != NULL,
                   "whoami enseña el alias");
    fails += check(nl_client_contacts(aliases, ids, NL_CLIENT_MAX_CONTACTS,
                                      &count) == 0 && count == 0,
                   "contactos vacios al principio");
    nl_client_lock();
    fails += check(nl_client_unlocked() == 0, "bloquear cierra");
    nl_client_set_password("contrasena-mala-larga");
    fails += check(nl_client_unlock(dir) != 0,
                   "contraseña mala no abre");
    fails += check(nl_client_unlocked() == 0,
                   "sigue bloqueado tras el fallo");
    nl_client_set_password(NULL);
    nl_client_set_sink(NULL, NULL);
    if (fails == 0) puts("test_client ok");
    return fails == 0 ? 0 : 1;
}
