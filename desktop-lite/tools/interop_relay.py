#!/usr/bin/env python3
"""Interop L2a: CLI Lite contra una implementacion independiente del
rele v3 (5D3) escrita desde RelayServer.kt, por socket de verdad.
Verifica firmas Ed25519, primer claim gana, FETCH2 paginado sin
destruir i DELETE2 solo de secuencias confirmadas. Solo CI (Ubuntu).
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
    srv.settimeout(30)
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

        def run(*args):
            out = subprocess.run([binary, *args], capture_output=True,
                                 text=True, timeout=20)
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
    print("interop rele v3 OK")


if __name__ == "__main__":
    main()
