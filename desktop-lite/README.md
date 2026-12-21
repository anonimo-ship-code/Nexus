# Nexus Desktop Lite — núcleo cripto C11

<!-- SPDX-License-Identifier: CC0-1.0 -->

Núcleo criptográfico en C11, sin dependencias salvo la libc, sin
asignación dinámica y sin RNG propio (el llamador aporta semillas,
escalares, monedas y nonces desde el CSPRNG de la plataforma).
Buffers de tamaño fijo, longitudes validadas antes de escribir,
intermedios secretos borrados con `nl_wipe()` y, ante un error, salidas
puestas a cero siempre que su tamaño se conoce.

## Estado honesto

| Primitiva | Estado | Verificación |
|---|---|---|
| SHA-512 (FIPS 180-4) | ✅ implementada | vectores FIPS + streaming |
| HMAC-SHA512 / HKDF-SHA512 (RFC 2104/5869) | ✅ implementada | RFC 4231; HKDF con entradas del caso 1 de RFC 5869, esperado cruzado con Python `hashlib`/`hmac` |
| X25519 (RFC 7748) | ✅ implementada | vectores RFC 7748 §5.2 y §6.1; rechazo de orden pequeño (salida cero) |
| Ed25519 (RFC 8032) | ✅ implementada | vectores RFC 8032 TEST 1–3; verificación estricta |
| ML-KEM-1024 (FIPS 203) | ✅ implementada | vectores NIST ACVP FIPS203: 80/80 casos ML-KEM-1024 (25 keyGen, 25 encaps, 10 decaps, 20 key-check) byte-exactos |
| Kalyna-512 + KGCM (DSTU 7624) | ✅ implementada | vectores publicados de Bouncy Castle (`DSTU7624Test`: bloque test 4, KGCM test 6, GMAC test 11) + cross-check Python independiente |

Pendiente honesto: el vector dorado cruzado generado desde la app
Android/Kotlin en CI (ver `docs/golden-vectors.md`). ML-KEM está probado
contra la especificación FIPS 203 vía ACVP y Kalyna/KGCM contra los
vectores publicados de Bouncy Castle, que es la referencia que usa
Android; falta cerrar el círculo con un vector generado por el propio
build de Nexus y la interop real Lite ↔ Android por relé (L2).

## Decisiones de implementación

- **Campo GF(2²⁵⁵−19)** (`src/fe25519.c`): 8 limbs de 32 bits siempre
  reducidos; la multiplicación parte los limbs en mitades de 16 bits
  para que todo producto parcial quepa en 64 bits — sin `__int128`, así
  el mismo código compila para i686/Pentium III. Es deliberadamente
  simple y auditable, no rápido: X25519/Ed25519 cuestan unos pocos ms en
  una CPU moderna y probablemente decenas de ms en un PIII (por encima
  de la estimación 3–10 ms del diseño Lite). Optimizar (radix 2²⁶,
  ventana en la multiplicación escalar) es trabajo posterior y debe
  hacerse contra estos mismos vectores.
- **Selecciones enmascaradas**: swaps del ladder X25519, selección en la
  multiplicación escalar Ed25519 (siempre suma) y reducciones
  condicionales no ramifican según datos secretos. No se afirma
  resistencia total a canales laterales (caché, consumo) ni se ha hecho
  auditoría externa.
- **X25519**: clamp RFC 7748 interno, bit alto de `u` enmascarado,
  `u ≥ p` reducido módulo p, salida todo-cero rechazada con
  `NL_ERR_SMALL_ORDER`.
- **Ed25519**: firma determinista RFC 8032 desde semilla de 32 B (el
  formato que exporta `Identity.kt`). Verificación estricta: rechaza
  `y ≥ p`, `x = 0` con bit de signo, `S ≥ L` y A/R de orden pequeño;
  ecuación cofactorless `[S]B = R + [k]A`.
- **HKDF**: sal ausente/vacía = 64 ceros, igual que RFC 5869 y que
  `Hkdf.kt` al pasar sal nula a Bouncy Castle. Salida 1..255·64 B.

## Licencia

Cada archivo lleva `SPDX-License-Identifier: CC0-1.0` y está escrito
desde las especificaciones públicas (FIPS 180-4, RFC 2104/5869/7748/
8032, FIPS 203 y parámetros del call-site `KalynaGcm.kt`). Excepción:
las tablas S-box de Kalyna son constantes del estándar DSTU 7624
extraídas de Bouncy Castle (licencia MIT, citada en `src/kalyna.c`).
Las constantes (K/IV de SHA-512, `d`, `√−1`, punto base) se derivaron
de sus definiciones con aritmética entera exacta, no se copiaron de
ninguna implementación. Sin código de terceros salvo esas constantes.

## Compilar y testear

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
./build/test_crypto        # o: ctest --test-dir build
```

Equivalente sin CMake:

```sh
cc -std=c11 -O2 -Wall -Wextra -Iinclude src/*.c tests/test_crypto.c -o test_crypto
./test_crypto
```
