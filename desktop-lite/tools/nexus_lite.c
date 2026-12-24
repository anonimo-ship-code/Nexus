/* SPDX-License-Identifier: CC0-1.0
 * CLI Nexus Lite: desde L4 toda la logica bibe en src/client.c
 * i la comparten la CLI i la GUI FLTK; aki solo keda el main.
 * Los comandos i codigos de salida son los de siempre:
 *   nexus-lite init|card|whoami|add-contact|contacts|send|poll|
 *   link-request|link-accept|approve-pairing|devices|
 *   revoke-device|renew-certificates|sync-request|
 *   inbox-tag|claim-pub|relay-put|relay-poll ... */
#include "nexus_lite/client.h"

int main(int argc, char **argv)
{
    return nl_cli_main(argc, argv);
}
