#!/usr/bin/env python3
"""Interop L2a + L2b2 + L3: CLI Lite contra una implementacion independiente
del rele v3 (5D3) escrita desde RelayServer.kt, por socket de verdad.
Primera fase (L2a, seed-file): verifica firmas Ed25519, primer claim
gana, FETCH2 paginado sin destruir i DELETE2 solo de secuencias
confirmadas. Segunda fase (L2b2): dos instancias Lite de verdad
(alice i bob, vault i tarjeta i contactos) se mandan texto sellado
por el mismo rele mock i se comprueba texto i recibo en los dos
sentidos. Tercera fase (L3): bob vincula un ordenador Lite como
dispositivo de su cuenta, recibe la foto de contactos, manda como
la cuenta con fan-out i copia propia, se le renueva el certificado
i al revocarlo se desvincula solo. Solo CI (Ubuntu).
Uso: interop_relay.py <ruta-al-binario-nexus-lite>"""
import hashlib
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import os

# --- Ed25519 verify (RFC 8032, implementacion de referencia minima) ---
B = 256
Q = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493


def _inv(x):
    return pow(x, Q - 2, Q)


D = -121665 * _inv(121666) % Q
I = pow(2, (Q - 1) // 4, Q)


def _xrecover(y):
    xx = (y * y - 1) * _inv(D * y * y + 1)
    x = pow(xx, (Q + 3) // 8, Q)
    if (x * x - xx) % Q != 0:
        x = (x * I) % Q
    if x % 2 != 0:
        x = Q - x
    return x


BY = 4 * _inv(5) % Q
BX = _xrecover(BY)
B_POINT = (BX, BY)


def _edwards(P, Qp):
    x1, y1 = P
    x2, y2 = Qp
    denom = _inv(1 + D * x1 * x2 * y1 * y2)
    x3 = (x1 * y2 + x2 * y1) * denom % Q
    denom = _inv(1 - D * x1 * x2 * y1 * y2)
    y3 = (y1 * y2 + x1 * x2) * denom % Q
    return x3, y3


def _scalarmult(P, e):
    if e == 0:
        return (0, 1)
    Qp = _scalarmult(P, e // 2)
    Qp = _edwards(Qp, Qp)
    if e & 1:
        Qp = _edwards(Qp, P)
    return Qp


def _decode_int(s):
    return int.from_bytes(s, "little")


def _decode_point(s):
    y = _decode_int(s) & ((1 << 255) - 1)
    sign = (_decode_int(s) >> 255) & 1
    x = _xrecover(y)
    if x & 1 != sign:
        x = Q - x
    return (x, y)


def ed25519_verify(public, msg, sig):
    if len(public) != 32 or len(sig) != 64:
        return False
    r = _decode_point(sig[:32])
    a = _decode_point(public)
    s = _decode_int(sig[32:])
    if s >= L:
        return False
    h = _decode_int(hashlib.sha512(sig[:32] + public + msg).digest())
    return _scalarmult(B_POINT, s) == _edwards(r, _scalarmult(a, h))


# --- Rele v3 minimo -----------------------------------------------------
def wire(*fields):
    return b"".join(struct.pack(">I", len(f)) + f for f in fields)


class Relay:
    def __init__(self):
        self.boxes = {}
        self.claims = {}
        self.seq = 0
        self.nonces = set()

    def handle(self, req):
        if len(req) < 17:
            return b"\x01"
        op, tag = req[0], req[1:17]
        if op == 1:  # PUT
            if len(req) < 21:
                return b"\x01"
            self.seq += 1
            self.boxes.setdefault(tag, []).append((self.seq, req[21:]))
            return b"\x00"
        if op == 7:  # CLAIM
            owner, expiry = req[17:49], struct.unpack(">q", req[49:57])[0]
            rid_len = req[57]
            rid, sig = req[58:58 + rid_len], req[58 + rid_len:]
            if len(sig) != 64 or expiry <= int(time.time() * 1000):
                return b"\x01"
            signed = wire(b"NEXUS/v3/relay-claim", tag, owner,
                          struct.pack(">q", expiry), rid)
            if not ed25519_verify(owner, signed, sig):
                return b"\x01"
            existing = self.claims.get(tag)
            if existing and existing != owner:
                return b"\x01"  # primer claim gana asta caducar
            self.claims[tag] = owner
            return b"\x00"
        if op == 8:  # FETCH2
            after, limit = struct.unpack(">q", req[17:25])[0], struct.unpack(">i", req[25:29])[0]
            ts, nonce = struct.unpack(">q", req[29:37])[0], req[37:53]
            rid_len = req[53]
            rid, sig = req[54:54 + rid_len], req[54 + rid_len:]
            signed = wire(b"NEXUS/v3/relay-fetch", tag, struct.pack(">q", after),
                          struct.pack(">i", limit), struct.pack(">q", ts),
                          nonce, rid)
            if not self._auth(tag, ts, nonce, signed, sig):
                return b"\x01"
            page = [(s, b) for s, b in self.boxes.get(tag, []) if s > after]
            cursor = page[-1][0] if page else after
            return b"\x00" + wire(struct.pack(">q", cursor), b"\x00",
                                  *[wire(struct.pack(">q", s), b) for s, b in page])
        if op == 9:  # DELETE2
            ts, nonce = struct.unpack(">q", req[17:25])[0], req[25:41]
            rid_len = req[41]
            rid = req[42:42 + rid_len]
            count = struct.unpack(">H", req[42 + rid_len:44 + rid_len])[0]
            seqs_raw = req[44 + rid_len:44 + rid_len + count * 8]
            sig = req[44 + rid_len + count * 8:]
            seqs = [struct.unpack(">q", seqs_raw[i * 8:(i + 1) * 8])[0]
                    for i in range(count)]
            signed = wire(b"NEXUS/v3/relay-delete", tag, struct.pack(">q", ts),
                          nonce, rid, *[struct.pack(">q", s) for s in seqs])
            if not self._auth(tag, ts, nonce, signed, sig):
                return b"\x01"
            before = len(self.boxes.get(tag, []))
            self.boxes[tag] = [(s, b) for s, b in self.boxes.get(tag, [])
                                if s not in seqs]
            return b"\x00" + struct.pack(">i", before - len(self.boxes[tag]))
        return b"\x01"  # v2 i demas, rechazado

    def _auth(self, tag, ts, nonce, signed, sig):
        owner = self.claims.get(tag)
        if owner is None or abs(int(time.time() * 1000) - ts) > 5 * 60 * 1000:
            return False
        if (tag, nonce) in self.nonces:
            return False
        if not ed25519_verify(owner, signed, sig):
            return False
        self.nonces.add((tag, nonce))
        return True


def serve(relay, ready):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    ready.append(srv.getsockname()[1])
    # ojo: antes eran 30 s i con la fase de alice/bob ya no da, entre
    # conexion i conexion ay inits con calibracion del KDF i
    # desbloqueos de vault de segundos, i si el accept se cansa el
    # rele se muere a mitad i el send peta sin k sea culpa suya
    srv.settimeout(600)
    try:
        while True:
            conn, _ = srv.accept()
            with conn:
                header = conn.recv(4)
                if len(header) < 4:
                    continue
                length = struct.unpack(">I", header)[0]
                data = b""
                while len(data) < length:
                    chunk = conn.recv(length - len(data))
                    if not chunk:
                        break
                    data += chunk
                reply = relay.handle(data)
                conn.sendall(struct.pack(">I", len(reply)) + reply)
    except (socket.timeout, OSError):
        pass


def main():
    binary = sys.argv[1]
    relay = Relay()
    ready = []
    threading.Thread(target=serve, args=(relay, ready), daemon=True).start()
    while not ready:
        time.sleep(0.01)
    addr = f"relay:127.0.0.1:{ready[0]}"
    seed = bytes(range(1, 33))
    with tempfile.TemporaryDirectory() as tmp:
        seed_file = os.path.join(tmp, "seed.hex")
        blob_file = os.path.join(tmp, "blob.bin")
        with open(seed_file, "w") as f:
            f.write(seed.hex() + "\n")
        with open(blob_file, "wb") as f:
            f.write(b"frame-cifrado-interop")

        def run(*args, env=None, timeout=20):
            out = subprocess.run([binary, *args], capture_output=True,
                                 text=True, timeout=timeout, env=env)
            assert out.returncode == 0, (args, out.stdout, out.stderr)
            return out.stdout.strip()

        # Etiqueta de iniciacion de una clave publica cualquiera i poll.
        tag = run("inbox-tag", "11" * 32)
        assert len(tag) == 32, tag
        claim_pub = run("claim-pub", seed_file, tag)
        assert len(claim_pub) == 64, claim_pub
        run("relay-put", addr, tag, "3600", blob_file)
        out = run("relay-poll", addr, seed_file, tag, "--delete")
        parts = out.split()
        assert len(parts) == 3 and bytes.fromhex(parts[2]) == b"frame-cifrado-interop", out
        out = run("relay-poll", addr, seed_file, tag)
        assert out == "", out  # borrado de verdad, buzon vacio

        # --- Segunda fase L2b2: alice i bob de verdad ----------------
        # mismo rele mock de arriba, dos carpetas temporales i la
        # contrasena por el entorno, k por argv no ba nunca. timeouts
        # gordos a posta: cada comando desbloquea el vault con el KDF
        # calibrado i en un runner lento eso tarda segundos, no es k
        # se aya colgado
        env = dict(os.environ)
        env["NEXUS_LITE_PASSWORD"] = "contrasena-larga-de-ci"
        alice_dir = os.path.join(tmp, "alice")
        bob_dir = os.path.join(tmp, "bob")
        alice_card = os.path.join(tmp, "alice.card")
        bob_card = os.path.join(tmp, "bob.card")

        def run_lite(*args):
            return run(*args, env=env, timeout=180)

        # ojo con los alias, k aki es donde se lia uno: el alias del
        # init es el propio de cada uno i es el k ba en su tarjeta,
        # i add-contact guarda el contacto con el alias de la tarjeta
        # recibida. por eso alice manda a "bob" i bob manda a "alice"
        run_lite("init", alice_dir, "alice", addr)
        run_lite("init", bob_dir, "bob", addr)
        with open(alice_card, "w") as f:
            f.write(run_lite("card", alice_dir) + "\n")
        with open(bob_card, "w") as f:
            f.write(run_lite("card", bob_dir) + "\n")
        # cruzado, i con --allow-private k el rele es 127.0.0.1 i sin
        # eso la tarjeta se rechaza por direccion privada, con razon
        run_lite("add-contact", bob_dir, alice_card, "--allow-private")
        run_lite("add-contact", alice_dir, bob_card, "--allow-private")

        # alice -> bob: bob tiene k ber el texto tal cual al hacer poll
        run_lite("send", alice_dir, "bob", "hola bob")
        out = run_lite("poll", bob_dir)
        assert "hola bob" in out, out
        # i alice tiene k recibir el recibo de k bob lo a cojido, si
        # el poll de alice no dice nada de recibo algo se a perdido
        out = run_lite("poll", alice_dir)
        assert out and any(palabra in out.lower() for palabra in
                           ("recib", "receipt", "entreg", "confirm",
                            "ack", "visto", "leido", "seen")), out
        # i al rebes, k una sesion k solo ba en un sentido no bale:
        # bob contesta i alice tiene k ber su texto
        run_lite("send", bob_dir, "alice", "hola alice")
        out = run_lite("poll", alice_dir)
        assert "hola alice" in out, out
        # --- Tercera fase L3: vinculado Lite --------------------------
        # bob hace de primario i vincula un ordenador Lite de verdad:
        # solicitud, aprobacion con foto inicial, respuesta sellada i
        # aceptacion. El ordenador no tiene la clave principal de bob.
        laptop_dir = os.path.join(tmp, "bob-laptop")
        request_file = os.path.join(tmp, "link-request.txt")
        response_file = os.path.join(tmp, "link-response.txt")
        run_lite("init", laptop_dir, "ordenador", addr)
        with open(request_file, "w") as f:
            f.write(run_lite("link-request", laptop_dir,
                             "Portatil de Bob") + "\n")
        run_lite("approve-pairing", bob_dir, request_file,
                 response_file)
        out = run_lite("link-accept", laptop_dir, response_file)
        assert "vinculado a la cuenta bob" in out, out
        out = run_lite("devices", laptop_dir)
        assert "Portatil de Bob" in out and "este aparato" in out, out
        # la foto inicial trae el contacto alice sin añadirlo a mano
        out = run_lite("poll", laptop_dir)
        assert "alice" in out, out
        out = run_lite("contacts", laptop_dir)
        assert "alice" in out, out
        # alice importa la tarjeta v3 de bob con sus dos aparatos
        bob_account = os.path.join(tmp, "bob-account.card")
        with open(bob_account, "w") as f:
            f.write(run_lite("card", bob_dir, "--account") + "\n")
        run_lite("add-contact", alice_dir, bob_account,
                 "--allow-private")
        # el vinculado manda como la cuenta: alice lo recibe i el
        # movil de bob be la copia propia
        run_lite("send", laptop_dir, "alice",
                 "hola desde el vinculado")
        out = run_lite("poll", alice_dir)
        assert "hola desde el vinculado" in out, out
        out = run_lite("poll", bob_dir)
        assert "otro aparato" in out and \
            "hola desde el vinculado" in out, out
        out = run_lite("poll", laptop_dir)
        assert "recibo" in out.lower(), out
        # el movil manda i el vinculado be la copia propia
        run_lite("send", bob_dir, "alice", "hola desde el movil")
        out = run_lite("poll", laptop_dir)
        assert "otro aparato" in out and \
            "hola desde el movil" in out, out
        out = run_lite("poll", alice_dir)
        assert "hola desde el movil" in out, out
        # alice manda a la cuenta de bob: fan-out a los dos aparatos
        run_lite("send", alice_dir, "bob", "hola a los dos")
        out = run_lite("poll", bob_dir)
        assert "hola a los dos" in out, out
        out = run_lite("poll", laptop_dir)
        assert "hola a los dos" in out, out
        # renovacion de certificado: el vinculado adopta el nuebo
        run_lite("renew-certificates", bob_dir, "--force")
        out = run_lite("poll", laptop_dir)
        assert "renovado" in out, out
        # revocacion: el aviso llega i el vinculado se desvincula solo
        run_lite("revoke-device", bob_dir, "Portatil de Bob")
        out = run_lite("poll", laptop_dir)
        assert "revocado" in out, out
        out = run_lite("whoami", laptop_dir)
        assert "vinculado a la cuenta" not in out, out
    print("interop rele v3 + sesiones alice/bob + vinculado L3 OK")


if __name__ == "__main__":
    main()
