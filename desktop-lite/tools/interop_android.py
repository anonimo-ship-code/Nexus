#!/usr/bin/env python3
"""Interop real Lite contra el nucleo Kotlin de Android, en CI.

Esto no es el rele mock de interop_relay.py ni vectores: aki hablan
tres piezas de verdad del repo, por socket, contra el rele JVM real
(:relay, el mismo RelayServer.kt k corre en produccion):

  1. La CLI de escritorio Kotlin (:desktop-cli sobre :core), k compila
     las MISMAS fuentes de nexus/app k la app de Android. Hace de
     movil: identidad, tarjeta v2/v3, sesiones sealed sender, primario
     k aprueba vinculaciones i revoca.
  2. La CLI Lite en C (nexus-lite), como contacto normal primero.
  3. Otra CLI Lite, vinculada como dispositivo de la cuenta Kotlin.

Se comprueba: tarjetas cruzadas, texto Lite->Kotlin con recibo,
texto Kotlin->Lite con recibo, vinculado Lite aprobado por el
primario Kotlin con foto de contactos, el vinculado manda como la
cuenta, fan-out a primario+vinculado i revocacion con
desvinculacion automatica. Si el protocolo de un lado se desbia del
otro, esto peta en CI i no en el movil del usuario.

Uso: interop_android.py --lite <nexus-lite> --kotlin <nexus>
     --relay-jar <nexus-relay.jar>
Solo CI (Ubuntu). Sin emulador: el nucleo Kotlin es el mismo codigo
k Android, lo k no se prueba aki es la UI ni el Keystore del movil.
"""
import argparse
import os
import socket
import subprocess
import sys
import tempfile
import time

# contrasena de CI para los tres vaults, por el entorno i nunca por
# argv, k argv se be en ps. larga por k Lite exige minimo 12
PASSWORD = "contrasena-larga-de-ci-interop"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lite", required=True)
    ap.add_argument("--kotlin", required=True)
    ap.add_argument("--relay-jar", required=True)
    args = ap.parse_args()

    port = free_port()
    relay_addr = f"127.0.0.1:{port}"
    lite_addr = f"relay:{relay_addr}"

    env = dict(os.environ)
    env["NEXUS_PASSWORD"] = PASSWORD
    env["NEXUS_LITE_PASSWORD"] = PASSWORD

    with tempfile.TemporaryDirectory() as tmp:
        # --- el rele JVM real, en memoria, puerto libre --------------
        relay = subprocess.Popen(
            ["java", "-jar", args.relay_jar, str(port),
             os.path.join(tmp, "relay-data"), relay_addr],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            # esperar a k escuche de verdad, k si el primer PUT llega
            # antes de tiempo el fallo parece del protocolo i no lo es
            deadline = time.time() + 60
            while True:
                if relay.poll() is not None:
                    raise AssertionError(
                        "el rele JVM murio al arrancar: "
                        + (relay.stdout.read() if relay.stdout else ""))
                try:
                    with socket.create_connection(("127.0.0.1", port),
                                                  timeout=2):
                        break
                except OSError:
                    if time.time() > deadline:
                        raise AssertionError("el rele JVM no escucha")
                    time.sleep(0.2)

            def run(cmd, timeout=240):
                out = subprocess.run(cmd, capture_output=True, text=True,
                                     timeout=timeout, env=env)
                assert out.returncode == 0, (cmd, out.stdout, out.stderr)
                return out.stdout.strip()

            # la CLI Kotlin: --data antes del comando, como manda su uso
            movil_dir = os.path.join(tmp, "movil-kotlin")
            lite_dir = os.path.join(tmp, "lite")
            laptop_dir = os.path.join(tmp, "lite-vinculado")

            def kotlin(*a, timeout=240):
                return run([args.kotlin, "--data", movil_dir, *a],
                           timeout=timeout)

            def lite(directory, *a, timeout=240):
                return run([args.lite, a[0], directory, *a[1:]],
                           timeout=timeout)

            def lite_poll_until(directory, needle, tries=6):
                # el poll de Lite es una pasada: si el deposito aun no
                # a llegado se repite, k el rele guarda i no se pierde
                last = ""
                for _ in range(tries):
                    last = lite(directory, "poll")
                    if needle in last:
                        return last
                    time.sleep(2)
                raise AssertionError(f"Lite no recibio {needle!r}: {last}")

            def kotlin_poll_until(needle, tries=4):
                # el poll Kotlin escucha unos segundos con el worker;
                # solo imprime lo nuebo, asi k si ya llego en una
                # pasada anterior no sale otra bez: por eso tambien se
                # mira el historial antes de darlo por perdido
                last = ""
                for _ in range(tries):
                    last = kotlin("poll", "--seconds", "15", timeout=300)
                    if needle in last:
                        return last
                    hist = kotlin("history", "lite")
                    if needle in hist:
                        return hist
                raise AssertionError(
                    f"Kotlin no recibio {needle!r}: {last}")

            # --- identidades i tarjetas cruzadas ----------------------
            kotlin("init", "--alias", "movil", "--relays", relay_addr)
            lite(lite_dir, "init", "lite", lite_addr)
            movil_card = os.path.join(tmp, "movil.card")
            lite_card = os.path.join(tmp, "lite.card")
            with open(movil_card, "w") as f:
                f.write(kotlin("card") + "\n")
            with open(lite_card, "w") as f:
                f.write(lite(lite_dir, "card") + "\n")
            # cada uno importa la tarjeta del otro: si el formato v2
            # de un lado no lo entiende el otro, peta aki
            out = kotlin("add-contact", "--file", lite_card)
            assert "lite" in out, out
            lite(lite_dir, "add-contact", movil_card, "--allow-private")
            assert "movil" in lite(lite_dir, "contacts")

            # --- Lite -> Kotlin, sesion sellada nueba -----------------
            lite(lite_dir, "send", "movil", "hola kotlin desde lite")
            kotlin_poll_until("hola kotlin desde lite")
            # i el recibo de vuelta, k sin recibo no ay entrega E2E
            out = lite_poll_until(lite_dir, "recibo")
            assert "recibo" in out.lower(), out

            # --- Kotlin -> Lite, misma sesion al rebes ----------------
            out = kotlin("send", "lite", "hola lite desde kotlin",
                         "--wait", "20", timeout=300)
            lite_poll_until(lite_dir, "hola lite desde kotlin")
            # el recibo de Lite tiene k llegar al Kotlin: se escucha
            # un rato i el historial tiene k marcarlo entregado
            kotlin("poll", "--seconds", "15", timeout=300)
            hist = kotlin("history", "lite")
            assert "hola lite desde kotlin" in hist, hist
            assert ("DELIVERED" in hist or "READ" in hist), hist

            # --- vinculado Lite aprobado por el primario Kotlin ------
            lite(laptop_dir, "init", "ordenador", lite_addr)
            request_file = os.path.join(tmp, "link-request.txt")
            response_file = os.path.join(tmp, "link-response.txt")
            with open(request_file, "w") as f:
                f.write(lite(laptop_dir, "link-request",
                             "Portatil Lite") + "\n")
            out = kotlin("approve-pairing", "--file", request_file,
                         "--out", response_file, timeout=300)
            assert "Portatil Lite" in out, out
            out = lite(laptop_dir, "link-accept", response_file)
            assert "vinculado a la cuenta movil" in out, out
            # la foto inicial del primario Kotlin trae el contacto
            # lite sin añadirlo a mano en el vinculado
            lite_poll_until(laptop_dir, "lite")
            assert "lite" in lite(laptop_dir, "contacts")

            # el contacto Lite importa la tarjeta v3 de la cuenta
            # Kotlin, con primario + vinculado dentro
            account_card = os.path.join(tmp, "movil-account.card")
            with open(account_card, "w") as f:
                f.write(kotlin("card", "--account") + "\n")
            lite(lite_dir, "add-contact", account_card,
                 "--allow-private")

            # el vinculado manda como la cuenta: lo recibe el contacto
            # Lite i el primario Kotlin be la copia propia
            lite(laptop_dir, "send", "lite",
                 "hola desde el vinculado lite")
            lite_poll_until(lite_dir, "hola desde el vinculado lite")
            kotlin_poll_until("hola desde el vinculado lite")

            # el contacto manda a la cuenta: fan-out al primario
            # Kotlin i al vinculado Lite, los dos tienen k berlo
            lite(lite_dir, "send", "movil", "hola a los dos aparatos")
            kotlin_poll_until("hola a los dos aparatos")
            lite_poll_until(laptop_dir, "hola a los dos aparatos")

            # --- revocacion desde el primario Kotlin ------------------
            out = kotlin("revoke-device", "Portatil Lite", timeout=300)
            assert "revocado" in out, out
            out = lite_poll_until(laptop_dir, "revocado")
            assert "revocado" in out, out
            out = lite(laptop_dir, "whoami")
            assert "vinculado a la cuenta" not in out, out
        finally:
            relay.terminate()
            try:
                relay.wait(timeout=10)
            except subprocess.TimeoutExpired:
                relay.kill()
    print("interop real Lite <-> nucleo Kotlin (rele JVM real) OK")


if __name__ == "__main__":
    main()
