# Nexus Desktop Lite — vectores dorados: qué existe y harness propuesto

Objetivo (fase L0 de `diseno-lite.md`): que la segunda implementación en C
no diverja de Kotlin. Vectores hex/JSON en el repo, ejecutados por **ambas**
implementaciones en CI; si Kotlin cambia el protocolo, los vectores cambian
y Lite rompe en CI, no en producción. Además, interop real Lite CLI ↔
núcleo JVM/Android por relé local como criterio de aceptación (los vectores
solos no bastan).

Estado: **propuesta**. No se ha generado ningún vector todavía: en la
máquina de preparación no hay Java y el clon local es antiguo
(ver `protocol-spec.md` §0/§16). Todo vector de protocolo debe generarse
desde `main` real en CI, nunca desde el clon ni desde los finales sueltos.

---

## 1. Vectores estándar que ya existen (no hay que inventarlos)

| Primitiva | Fuente estándar | Qué cubre | Hueco para Nexus |
|---|---|---|---|
| SHA-512 | FIPS 180-4, ejemplos del apéndice (p. ej. `"abc"`, mensaje largo, millón de `a`) | compresión, padding, longitudes | ninguno; incluir también entradas Nexus típicas (etiqueta‖clave) como vectores de protocolo |
| SHA-256 | FIPS 180-4 | malla v2 | fuera de Lite v1 |
| HKDF | RFC 5869 apéndice A: casos con **SHA-256** (1–3) y SHA-1 (4–7) | extract/expand, sal ausente, info vacía/larga | **no hay casos oficiales HKDF-SHA512 en el RFC**: los de Nexus (sal vacía = 64 ceros, sal=transcript, info=`NEXUS/...`, L=16/32/64/128/176/240) deben generarse con BC y cruzarse con una segunda implementación independiente en el harness (p. ej. cálculo manual HMAC-SHA512 en el propio test) para no consagrar un bug de BC |
| HMAC-SHA512 | RFC 4231 (casos HMAC-SHA-512) | base de HKDF/PBKDF2 | — |
| PBKDF2 | RFC 6070 es PBKDF2-HMAC-SHA1; para HMAC-SHA512 hay vectores en borradores/NIST pero no un RFC único canónico | vault escritorio/Lite | generar con BC/JCE y cruzar con implementación manual; fijar iteraciones/sal del formato antes (§10.2 de la spec) |
| scrypt | RFC 7914 §12 (vectores scrypt completos) | backup NXB2 (N=2^15,r=8,p=1,dkLen=64 es combinación Nexus) | generar el caso Nexus exacto, incluida la contraseña `frase‖"\0"‖password` |
| X25519 | RFC 7748 §5.2 (vectores de función, iterado 1 y 1000 veces) y §6.1 (Alice/Bob, secreto compartido) | clamp, u-coordinate, secreto | **orden pequeño**: el RFC no da la lista de rechazo de Nexus; añadir vectores negativos con los puntos de orden pequeño conocidos (u = 0, 1, p−1, etc. y la lista clásica de 12 valores) esperando DH todo cero/rechazo, y verificar qué hace BC (excepción) frente a ref10 en C |
| Ed25519 | RFC 8032 §7.1 (TEST 1–1024, incluidos mensajes largos y el caso de verificación con clave/firma especiales) | firma determinista, verificación | rechazos Nexus extra: clave toda cero, mitades de firma toda cero; maleabilidad/puntos débiles quedan fuera (residuo fase 6) — documentar qué acepta BC para que C (ref10) no acepte/rechace distinto sin saberlo |
| ML-KEM-1024 | FIPS 203 (parámetros y algoritmos internos deterministas `KeyGen_internal(d,z)`, `Encaps_internal(ek,m)`, `Decaps`) + vectores ACVP de NIST (keyGen/encapDecap, JSON) para ML-KEM-1024 | tamaños ek1568/dk3168/ct1568/ss32, encapsulación, rechazo implícito | la API pública de BC puede no exponer las variantes internas con semilla; ver §3.3. Fijar si `encoded` de BC es la dk cruda FIPS 203 |
| Base45 | RFC 9285 §4 (ejemplos: `"AB"→"BB8"`, `"Hello!!"→"QED8WEX0"`, `"base-45"→"QCLQE7W581"`, `"ietf!"→"QED8WEK3"`) | codificación QR | negativos Nexus: longitud mod 3 = 1, carácter inválido, trío >0xFFFF |
| Base64url | RFC 4648 §5/§10 | texto de tarjeta sin relleno | formas no canónicas que Java acepta (con `=`, blancos eliminados antes) |
| Kalyna / DSTU 7624 | **sin vectores oficiales accesibles**: la norma DSTU 7624 es de pago y los vectores oficiales no están disponibles en las fuentes del proyecto (`diseno-lite.md`) | — | la referencia de facto es Bouncy Castle, igual que hoy en Android: hay que **generar** los vectores desde BC (§3.2). Esto valida «C = BC», no «BC = DSTU»; decirlo así en el repo |
| KGCM | sin vectores públicos conocidos para Kalyna-512 con nonce/tag de 512 bits en las fuentes del proyecto | — | generar desde BC, incluidos AAD múltiplo de 64 y framing Nexus |

Ejemplos estándar que se pueden copiar ya (verificar transcripción contra
la fuente al incorporarlos; no fiarse de este documento):

- SHA-512(`"abc"`) =
  `ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f`
- SHA-512(`""`) =
  `cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e`
- Ed25519 RFC 8032 TEST 1: semilla
  `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60`,
  pública `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`,
  mensaje vacío, firma
  `e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b`.
- X25519 RFC 7748 §6.1: Alice privada
  `77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a`,
  pública `8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a`;
  Bob pública `de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f`;
  secreto compartido
  `4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742`.

Regla de incorporación: cada vector estándar entra con su cita
(documento, sección, caso) y se transcribe de la fuente, no de memoria ni
de este resumen. Si un valor de arriba difiriera de la fuente, manda la
fuente y se corrige este documento.

---

## 2. Qué vectores de protocolo hacen falta (generados, no estándar)

Por capas, en orden de L1/L2. Cada uno con entradas fijas y salidas
esperadas byte a byte; los negativos con el rechazo esperado.

1. **Codificación**: `Wire.concat/split` (vacío, campos vacíos, límites
   maxFields/maxFieldBytes, prefijo truncado/negativo), int64/int32 BE,
   hex, Base45/Base64url de tarjeta, direcciones válidas/privadas.
2. **Identidad**: semilla fija → pública, firma de mensajes fijos,
   contactId, huella, tag inbox; rechazos Ed25519 nulos.
3. **Kalyna-512-KGCM Nexus** (§3.2): bloque suelto, KGCM crudo y
   `KalynaGcm` con framing/buckets.
4. **HKDF Nexus**: cada etiqueta `NEXUS/...` con ikm/sal fijos y la L real
   (message-key, next-chain, mailbox i/r en días concretos, vault,
   sealed-sender-key, root, ratchet-root, epoch-chains, confirm/1 y /2,
   legacy-root).
5. **Bundle v2**: claves fijas (identidad semilla, ML-KEM ek/dk de vector
   ACVP o generado, X25519 privada fija) → `signedBytes`, firma,
   `toBytes` (1768 B), parseo y rechazos (tamaños, generación 0, vida
   >14 d, firma manipulada); bundle legacy v1 solo lectura.
6. **Tarjeta v2**: alias/direcciones/fechas/generación fijos → bytes,
   texto `nexus2:`, QR `NEXUS2:`, firma; manipulación de alias/ruta ⇒
   rechazo; v1 legacy; direcciones privadas.
7. **Iniciación sellada 5D completa**: identidad y bundle fijos, efímera
   X25519 fija, encapsulación ML-KEM fijada (ct+secreto de vector),
   `createdAt` fijo, nonce de envoltura fijo → transcript, firma,
   coreHash, envelopeKey, envoltura 192 B, `Initiation.toBytes` 1904 B,
   raíz/cadenas/sessionId/mailboxSecret/rootKey derivados; aceptación y
   rechazos (envoltura manipulada, otro bundleId, caducada, formato claro
   antiguo, DH orden pequeño).
8. **Sesión**: cadena fija → paquetes contador 0,1,2 con `messageId` y
   nonce fijos (hace falta seam de aleatoriedad, §3.3) y buckets 512/
   1024/…; apertura fuera de orden con saltadas, replay, salto >64,
   TTL caducado/reclamado excesivo, sesión >14 d; payloads TEXT/RECEIPT.
9. **Ratchet 4B**: oferta/aceptación/confirmación/ack completos con
   efímeras fijas → offerHash, transcript, newRoot, cadenas, MACs,
   paquetes de confirmación; paquete en vuelo de época anterior; oferta
   duplicada (misma aceptación), simultánea, orden pequeño; export/restore
   17 campos y migración 9 campos.
10. **Relé v2**: bytes exactos y firmas de CLAIM (kind 0/1), FETCH2,
    DELETE2 con nonce/ts fijos; respuestas PUT/FETCH/FETCH2 paginada/
    DELETE2; rechazos (nonce repetido, ts fuera de ±5 min, claim ajeno,
    inbox squatting desplazado, GET v1 ⇒ status 2).
11. **Vault**: masterKey fija → archivo completo (nonce fijo) y reapertura;
    vault de escritorio cuando exista formato (§10.2 de la spec).
12. **Backup NXB2**: **bloqueado** hasta resolver la discrepancia de AAD
    (spec §11); entonces frase/password/salt fijos → backupId, tags,
    clave scrypt, blob, fragmentos k=3/n=5 y recuperación con fragmento
    envenenado; NXB1 legacy de lectura.
13. **Grupos**: GroupState firmado fijo; GROUP_TEXT cuando se confirme su
    formato fase 3. Fuera de Lite v1, pero barato de fijar.
14. **Padding/poll/malla**: `bucketFor` en los bordes (508/509, 65532/
    65533…), `PollPolicy` extremos, `MeshPrivacy` tagProof/ephemeralId
    fijos (aunque Lite no haga malla, fija SHA-256 y etiquetas).

Vectores negativos en cada capa: un bit cambiado en firma/tag/AAD,
longitudes ±1, campos de más, fechas en los bordes exactos de frescura
(5 min, 72 h, 48 h, 14 d, 30 d, 366 d) y contadores en los bordes
(64/65 de salto, 100 mensajes/24 h de época).

---

## 3. Harness Kotlin propuesto (genera en CI, sin Java local)

### 3.1 Dónde vive y cómo se ejecuta

- Un test/harness en el repo Android (p. ej.
  `app/src/test/java/org/nexus/p2p/golden/GoldenVectorsTest.kt` o un
  módulo `:golden` si D1 ya creó `:core`), que **verifica** los vectores
  commiteados en cada CI y solo los **regenera** cuando se le pide
  explícitamente (propiedad del sistema / variable de entorno, p. ej.
  `NEXUS_GOLDEN_WRITE=1`), escribiendo en un directorio de salida que CI
  sube como artefacto. Nada de regenerar en silencio en un build normal:
  un cambio de protocolo debe verse como diff de vectores revisado.
- Ejecución: GitHub Actions (matriz existente del repo; sin Java en la
  máquina de preparación, como el resto de fases). Flujo: subir harness →
  CI verifica contra vectores commiteados (al principio, vacío o solo
  estándar) → lanzar regeneración manual (`workflow_dispatch` o commit con
  la bandera) → descargar artefacto → revisar diff → commitear vectores.
- El harness imprime en la cabecera de cada archivo: commit de `main`,
  versión de Bouncy Castle, JDK, y versión del esquema de vectores.
  **Primero hay que extraer la versión exacta de BC de `main`**
  (no consta en las fuentes leídas) y fijarla: un cambio de BC que altere
  ML-KEM/Kalyna debe romper el diff, no pasar desapercibido.

### 3.2 Kalyna-512-KGCM desde Bouncy Castle

Tres niveles, todos con clave/nonce/AAD/plaintext fijos derivados de
semillas de test (§4):

1. **Bloque DSTU7624Engine(512)** crudo: cifrar/descifrar bloques de 64 B
   con varias claves (ceros, incremental, aleatoria de semilla). Esto es
   lo que el port C de Kalyna debe igualar primero; si el bloque difiere,
   KGCM no puede coincidir.
2. **KGCMBlockCipher crudo**: clave 64, nonce 64, tag 512 bits, AAD de
   0/64/128 B, plaintext de 0, 1, 63, 64, 65, 128 y 512 B (incluye bloque
   parcial aunque Nexus lo evite, para fijar el comportamiento BC que el
   port C replica), y descifrado con tag manipulado.
3. **`KalynaGcm` Nexus**: framing (longitud + ceros), buckets 5C en los
   bordes, AAD no múltiplo de 64 ⇒ rechazo, relleno no cero ⇒ rechazo,
   nonce explícito (el parámetro ya existe en `encrypt`).

Si algún día aparecen vectores oficiales DSTU 7624 accesibles, se añaden
como capa 0 y se comprueba BC contra ellos; hasta entonces la referencia
declarada es BC.

### 3.3 Aleatoriedad determinista: el problema y la solución

El código actual crea `SecureRandom()` privados sin seam en identidad,
ML-KEM, handshake (efímera, bundleId), sesión (messageId), Kalyna (nonce
por defecto), Messenger y relé cliente (nonce FETCH2). Sin seam no hay
vectores de protocolo reproducibles. Opciones, en orden de preferencia:

1. **Construir los objetos a mano en el harness** donde la API lo permite
   sin tocar producción: identidad desde semilla (`LocalIdentity.restore`),
   bundle con claves fijas y firma calculada en el test, `KalynaGcm` con
   nonce explícito, HKDF/Wire/Base45 puros, firmas de relé con
   `sign` inyectado, desencapsulación ML-KEM (determinista dados dk+ct),
   verificación Ed25519. Cubre primitivas, tarjeta, bundle, relé, vault
   (con nonce… el vault no acepta nonce: ver punto 2) y la mitad
   receptora de la iniciación.
2. **Seam mínimo de aleatoriedad solo para tests** en producción: inyectar
   una fuente de bytes (`RandomSource`/`SecureRandom` parametrizable) en
   `MlKem1024`, `HybridHandshake`, `Session`, `KalynaGcm.newNonce`,
   `BackupManager` y `RelayClient`, con defecto `SecureRandom` real.
   Cambio pequeño y revisable; el harness pasa un generador determinista
   (p. ej. contador HKDF-SHA512 con semilla de test, §4) y fija así
   efímeras, encapsulaciones, nonces, messageIds y bundleIds. Es la vía
   para vectores completos de iniciación/sesión/ratchet.
   - ML-KEM: si BC consume aleatoriedad de la fuente inyectada en orden/
     cantidad internos, el vector queda atado a esa versión de BC
     (documentarlo; por eso se fija la versión). Alternativa más estable:
     vector de encapsulación como par (ek, ct, secreto) registrado y
     verificado por desencapsulación + re-encapsulación solo si BC expone
     `Encaps_internal` con `m` fija en la versión de main — comprobarlo
     antes de diseñar el harness alrededor.
   - X25519/Ed25519 desde bytes fijos no necesitan seam.
3. **Nunca** sembrar `SecureRandom` global ni usar semillas fijas fuera
   del harness: las claves de vector son públicas y jamás deben aparecer
   en producción. El harness debe fallar si se ejecuta con la bandera de
   escritura fuera de CI/test.

### 3.4 Verificación cruzada para no consagrar bugs

- HKDF-SHA512, PBKDF2-HMAC-SHA512 y scrypt Nexus: el harness calcula
  también el valor con una implementación manual mínima (HMAC sobre
  SHA-512 / bucle PBKDF2) y exige igualdad con BC.
- Backup NXB2: el primer vector debe ser crear→recuperar en Kotlin; si
  falla por la discrepancia de AAD (spec §11), eso confirma el bug en
  main o en el final, y se corrige el protocolo antes de fijar vectores.
- Cada vector de protocolo incluye al menos una comprobación de ida y
  vuelta en el lado Kotlin (parsear lo generado, abrir lo sellado) además
  de la igualdad byte a byte, para detectar vectores «correctos pero
  ilegibles».

---

## 4. Formato de archivo de vectores propuesto

Un archivo por capa en el repo (p. ej. `golden/01-encoding.json`,
`golden/03-kalyna.json`, `golden/07-sealed-sender.json`), JSON UTF-8 con
hex en minúsculas para todo byte string. Esquema:

```json
{
  "schema": 1,
  "layer": "sealed-sender",
  "generatedFrom": {
    "commit": "<sha de main>",
    "bouncyCastle": "<versión exacta>",
    "jdk": "<versión>",
    "generator": "GoldenVectorsTest",
    "warning": "Claves de test públicas. Nunca usar en producción."
  },
  "vectors": [
    {
      "name": "initiation-basic",
      "kind": "protocol",
      "inputs":  { "initiatorSeed": "…hex…", "createdAtMillis": 1800000000000 },
      "outputs": { "initiationBytes": "…hex…", "sessionId": "…hex…" },
      "notes": "Bundle generación 7, época 0."
    },
    {
      "name": "initiation-tampered-envelope",
      "kind": "negative",
      "inputs":  { "initiationBytes": "…hex…" },
      "expect":  { "reject": "BAD_SIGNATURE" }
    }
  ]
}
```

Reglas:

- Nombres estables (`kebab-case`, capa + caso); renombrar un vector es un
  cambio revisado, no un efecto colateral de regenerar.
- Entradas siempre explícitas y completas: quien implemente en C no debe
  necesitar adivinar una semilla ni un orden de consumo de RNG. Si un
  vector depende del generador determinista del harness, la semilla y el
  algoritmo del generador van en `inputs` y en este documento.
  Generador propuesto para el harness: bloque i =
  `HKDF-SHA512(ikm = semillaDeTest, salt = vacío,
  info = "NEXUS/golden-rng/" + i, L = 64)`, consumido en orden; semillas
  de test derivadas como `SHA-512("NEXUS/golden/<capa>/<caso>")` para que
  sean obviamente públicas y distintas por caso. (Etiquetas solo de test,
  nunca de protocolo.)
- Los vectores estándar (§1) van en su propio archivo con la cita de la
  fuente en cada caso (`"source": "RFC 8032 §7.1 TEST 1"`), separados de
  los generados, para que regenerar nunca los reescriba.
- Tamaño: los vectores con ML-KEM llevan claves/ct de 1568 B en hex
  (≈3,1 KB por campo); decenas de casos ⇒ cientos de KB por archivo.
  Aceptable en repo; si crece, se parte por capa, no se comprime (el diff
  debe seguir siendo revisable).
- El runner C de Lite lee el mismo JSON (parser mínimo de test, fuera del
  binario) y el runner Kotlin lo verifica en CI; ambos deben fallar con
  el nombre del vector y el primer byte que difiere.
- Negativos: `expect.reject` usa los nombres de error de la spec
  (`MALFORMED`, `BAD_SIGNATURE`, `REPLAY`, …) o `reject: true` donde el
  código actual solo devuelve null/false (ratchet, relé).

---

## 5. Orden de trabajo L0 y huecos

1. Extraer de `main`: versión BC/JDK, archivos reales de `Messenger`,
   `Vault`, `Models`, `Wire`, `KalynaGcm` 5C y resolver los huecos
   bloqueantes de la spec §16 (backup AAD, vault escritorio, GROUP_TEXT,
   `initSeen`, claims/cursor).
2. Harness con vectores estándar + primitivas (sin seam): SHA/HKDF/
   X25519/Ed25519/ML-KEM decaps/Base45/Kalyna (§3.2).
3. Seam de aleatoriedad (§3.3 punto 2) + vectores de protocolo completos.
4. Runner C contra los mismos archivos; interop Lite CLI ↔ JVM por relé
   local en CI como aceptación L2.

Huecos que este documento no puede cerrar desde las fuentes leídas:
versión de BC y si expone ML-KEM interno determinista; formato de vault
de escritorio; discrepancia AAD de backup; formato GROUP_TEXT fase 3;
encodings de estado local que deban cruzar por backup. Hasta cerrarlos,
esos vectores quedan marcados como bloqueados, no inventados.

---

## Estado tras implementar ML-KEM y Kalyna (21 dic 2026)

- **ML-KEM-1024**: validado localmente contra los vectores oficiales
  NIST ACVP (`usnistgov/ACVP-Server`, `ML-KEM-keyGen-FIPS203` e
  `ML-KEM-encapDecap-FIPS203`, `internalProjection.json`;
  SHA-256 `1708c2d5…d713` y `42d4cf08…f055`): 80/80 casos
  ML-KEM-1024 byte-exactos (25 keyGen, 25 encaps, 10 decaps con
  rechazo implícito, 20 key-check). El test del repo incluye el
  caso keyGen tcId 51 (hashes SHA-512 de ek/dk) + encaps/decaps.
- **Kalyna-512/KGCM**: validado contra los vectores publicados de
  Bouncy Castle (`DSTU7624Test.java`, bcgit/bc-java main: bloque
  test 4, KGCM test 6 y GMAC test 11, 512/512) y cruzado con una
  reimplementación Python independiente validada a su vez contra
  esos vectores (12 casos con framing Nexus, AAD 0/64/128/192,
  tamper de tag/AAD/CT/nonce). El test del repo incluye un vector
  framed completo. Esto prueba «C = BC publicado», no «BC = DSTU».
- **Sigue pendiente**: vector dorado generado desde el build Android
  de Nexus en CI e interop Lite ↔ Android por relé local (L2).
