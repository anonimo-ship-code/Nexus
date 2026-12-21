# Nexus — especificación de protocolo para Desktop Lite (extraída, no normativa aún)

Estado: **borrador de extracción**. Describe el protocolo tal como se deduce de
las fuentes disponibles en la máquina de preparación, para que el núcleo C de
Desktop Lite se escriba contra esta spec y contra vectores dorados
(`golden-vectors.md`), no traduciendo Kotlin línea a línea.

## 0. Procedencia y nivel de confianza (leer antes de implementar)

Fuentes leídas como texto plano (nunca ejecutadas/compiladas):

- **Clon antiguo** `~/workspace/projects/Nexus/nexus/app/src/main/java/org/nexus/p2p/{security,session,messaging,transport,storage,domain,mesh,recovery,relay}/*.kt`.
  Es anterior a las fases: tarjeta v1, bundle v1, iniciación v1 en claro,
  relé v1 (PUT/GET/FETCH), sesión sin ratchet de épocas, sin padding 5C.
  Solo es fiable para lo que ninguna fase posterior tocó.
- **Finales** de fase 1B, 2, 3, 4 (4A), 4B, 5C y 5D (5D1) en
  `~/workspace/your_files/nexus/fase*/finales/`, y sus **diseños**
  `diseno-fase*.md`. Los finales son archivos completos sueltos (p. ej.
  `Handshake.kt` de 5D, `Session.kt` de 4B, `Transport.kt`/`RelayServer.kt`
  de fase 2, `BackupManager.kt` de fase 3, `ContactCard-v2.kt.txt` de 1B,
  `PaddingPolicy.kt`/`MeshPrivacy.kt`/`PollPolicy.kt` de 5C), no el árbol
  completo: los cambios que cada fase hizo en `Messenger.kt`, `Vault.kt`,
  `Models.kt`, `Wire.kt`, `KalynaGcm.kt` o `MeshNode.kt` solo constan por su
  diseño, no byte a byte.
- `desktop/diseno-desktop.md` y `desktop/diseno-lite.md`: diseño futuro
  (dispositivos vinculados D2–D5, tarjeta v3, fan-out, sincronización).
  **No es protocolo actual**: no hay formato byte a byte de tarjeta v3,
  certificado de dispositivo ni eventos de sincronización. Ver §15.

Marcas usadas en todo el documento:

- `[CLON]` — literal del clon antiguo; ninguna fase lo cambió según diseños.
- `[FINAL n]` — literal de un archivo completo de `fase n/finales/`.
- `[DISEÑO n]` — descrito en el diseño de la fase n, sin código final que lo
  confirme byte a byte.
- `[NO CONFIRMADO]` — **no verificado contra `main` real**. Todo lo de este
  documento está, en rigor, sin confirmar contra `main`: el clon es antiguo y
  los finales son la copia de preparación; si al subir una fase algo difirió
  (p. ej. una corrección en CI), esta spec no lo sabe. La marca se pone
  además donde ni siquiera hay final/diseño que lo fije (huecos, §16).
- `[LITE]` — decisión propuesta para Desktop Lite, no protocolo actual.

Regla de oro: **ningún formato marcado `[NO CONFIRMADO]` en §16 se implementa
en C hasta tener un vector dorado generado desde `main` o el archivo real.**

Convenciones: todos los enteros multibyte son **big-endian** (Java
`ByteBuffer`/`DataOutputStream` por defecto) salvo que se diga otra cosa.
`‖` = concatenación cruda. `Wire(...)` = codificación de §2.1. Tiempos en
milisegundos Unix salvo TTL de relé/malla (segundos). Tamaños en bytes.

---

## 1. Primitivas y parámetros exactos

| Primitiva | Parámetros Nexus | Fuente |
|---|---|---|
| SHA-512 | FIPS 180-4, salida 64 B | `[CLON]` |
| SHA-256 | solo malla v2 (§13) y blob id malla v1 | `[CLON]`/`[FINAL 5C]` |
| HKDF | RFC 5869 con **SHA-512 siempre**; `info` = etiqueta de dominio ASCII; sal vacía ⇒ sal de 64 ceros (equivalente RFC) | `[CLON]` `Hkdf.kt` |
| Ed25519 | RFC 8032, clave pública 32 B, semilla privada 32 B, firma 64 B (Bouncy Castle `Ed25519Signer`, determinista) | `[CLON]` |
| X25519 | RFC 7748, claves 32 B, secreto 32 B; privado = 32 B crudos (BC aplica el clamp al operar) | `[CLON]` |
| ML-KEM-1024 | FIPS 203: clave de encapsulación (pk) **1568 B**, clave de desencapsulación (dk, codificación BC) **3168 B**, ciphertext **1568 B**, secreto compartido **32 B** | `[CLON]`/`[FINAL 5D]` (pk/ct); dk 3168 = tamaño FIPS 203, `[NO CONFIRMADO]` contra BC en main |
| Kalyna-512 + KGCM | DSTU 7624 bloque/clave **512 bits**, modo KGCM de Bouncy Castle (`DSTU7624Engine(512)` + `KGCMBlockCipher`), clave 64 B, nonce **64 B**, tag **512 bits (64 B)** anexado tras el ciphertext | `[CLON]` `KalynaGcm.kt` |
| scrypt | solo backup: N=2^15 por defecto, r=8, p=1, dkLen=64 (§11) | `[FINAL 3]` |
| PBKDF2-HMAC-SHA512 | solo vault de escritorio D1: 600 000 iteraciones, sal aleatoria (tamaño/cabecera `[NO CONFIRMADO]`, §10.2) | `[DISEÑO desktop]` |

HKDF: la longitud de salida válida es 1..255·64. En Nexus se piden 16, 32,
64, 128, 176 y 240 B según el sitio (ver cada derivación).

### 1.1 Kalyna-512-KGCM con framing Nexus `[CLON]`, padding `[FINAL 5C]`

`KalynaGcm.encrypt(clave64, aad, plaintext, nonce64 = aleatorio)`:

1. `clave` exactamente 64 B; `nonce` exactamente 64 B; **`aad.size` múltiplo
   de 64** (si no, rechazo antes de cifrar). Toda AAD del protocolo se
   construye ya múltiplo de 64 (hash SHA-512 de 64 B, o cabecera rellenada).
2. Framing del plaintext: `int32BE(longitud) ‖ plaintext ‖ ceros` hasta
   múltiplo de 64. Desde 5C, en paquetes de sesión el total enmarcado se
   rellena hasta el **bucket** de §8.3 (parámetro `padBucketBytes`, defecto
   64 = comportamiento anterior; vault/backup/sealed-sender usan el defecto).
   Plaintext máximo 16 MiB.
3. Salida: `nonce` (aparte) y `ciphertext ‖ tag64`, con
   `|ciphertext| = |enmarcado|`.

Descifrado: verifica tag; el enmarcado debe ser ≥64 y múltiplo de 64; la
longitud declarada debe ser ≥0, ≤ tamaño−4 y ≤16 MiB; **todos los bytes de
relleno tras el plaintext deben ser cero**, si no, rechazo.

Consecuencia para Lite: el port C debe replicar BC KGCM con nonce/tag de
512 bits y AAD múltiplo de 64, incluidos los casos borde de bloque parcial
que el framing evita en el plaintext pero no necesariamente en la AAD
(la AAD siempre es múltiplo de 64 por construcción).

### 1.2 Identidad, ID de contacto, huella, buzón de iniciación `[CLON]`

- Identidad local: `id` aleatorio de 16 B + par Ed25519. La semilla (32 B)
  solo se guarda envuelta (§10). El `id` de 16 B no viaja en la tarjeta; el
  identificador público se deriva de la clave:
- `contactId = hex_lower(SHA-512("NEXUS-ID" ‖ identityKey)[0..16))` — 32
  caracteres hex. Nótese: la etiqueta va **sin** prefijo de longitud
  (concatenación cruda etiqueta‖clave), igual en huella y buzón.
- Huella para comparar fuera de banda:
  `SHA-512("NEXUS-FP-v1" ‖ identityKey)[0..30)`, hex minúsculas, 12 grupos
  de 5 caracteres separados por un espacio (240 bits).
- Etiqueta de buzón de iniciación (inbox):
  `tag = SHA-512("NEXUS/v1/inbox" ‖ identityKey)[0..16)`. Pública para quien
  tenga la tarjeta; el relé la puede verificar en el CLAIM kind 0 (§9).

Verificación Ed25519 `[CLON]` + `[DISEÑO 4]`: clave ≠32 B o firma ≠64 B ⇒
falso; desde 4A también **clave pública toda cero o cualquiera de las dos
mitades de 32 B de la firma toda cero ⇒ falso** antes de verificar. No hay
validación completa de puntos débiles/maleabilidad (residuo fase 6).

---

## 2. Codificaciones

### 2.1 `Wire` `[CLON]`, límites `[DISEÑO 2]`

```
Wire.concat(f1..fn) = int32BE(|f1|)‖f1 ‖ int32BE(|f2|)‖f2 ‖ ...
```

- `Wire.split` recorre campos con prefijo de 4 B; rechaza si quedan <4 B,
  si la longitud es negativa o supera lo que queda. Desde fase 2 acepta
  `maxFields`/`maxFieldBytes` y los llamantes sensibles pasan límites
  estrechos (citados en cada formato); **los valores por defecto exactos no
  constan en finales/diseños** `[NO CONFIRMADO]` (diseño 2: «defectos amplios
  para Vault/chat»).
- `longBytes` = int64BE, `intBytes` = int32BE; desde fase 2 `toLong/toInt`
  exigen tamaño exacto (8/4) `[DISEÑO 2]`.
- `ascii` = US-ASCII, `utf8`/`string` = UTF-8. Ojo: `String(bytes, UTF_8)`
  de Java **sustituye** secuencias inválidas por U+FFFD en vez de rechazar;
  un parser C estricto rechazaría tarjetas que Kotlin acepta (y cuya firma
  luego no verificaría al reserializar el alias sustituido). Lite debe
  decidir: replicar sustitución o rechazar; en la práctica la firma acota el
  impacto. `[NO CONFIRMADO]` qué hace main hoy en cada campo.
- `hex` = minúsculas, sin separadores. `unhex` exige longitud par y acepta
  mayúsculas/minúsculas (parseo base 16 de Java); sin prefijo `0x`.

### 2.2 Base45 (QR) `[CLON]`

RFC 9285. Alfabeto exacto (45): `0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:`
(incluye espacio). Cada par de bytes `n = b0·256+b1` ⇒ 3 caracteres
`A[n mod 45] A[(n/45) mod 45] A[n/2025]`; byte final suelto ⇒ 2 caracteres.
Decodificar: longitud mod 3 ≠ 1; carácter fuera del alfabeto ⇒ rechazo;
valor de trío >0xFFFF o de par >0xFF ⇒ rechazo.

### 2.3 Base64url (texto de tarjeta) `[FINAL 1B]`

`Base64.getUrlEncoder().withoutPadding()` sobre los bytes de la tarjeta,
con prefijo `nexus2:` (o `nexus1:` legacy). Al leer texto se **eliminan
todos los blancos** antes de decodificar. El decodificador URL de Java
acepta también relleno `=` si viene; no consta rechazo de formas no
canónicas `[NO CONFIRMADO]`.

### 2.4 Direcciones `[CLON]` + validación `[FINAL 1B]`

Texto `tcp:host:puerto` o `relay:host:puerto`. Parseo: primer `:` separa el
esquema, último `:` separa el puerto (1..65535); el host es lo de en medio
(sin soporte IPv6 con corchetes: un host con `:` no pasa la validación de
tarjeta). Validación de tarjeta: ≤128 caracteres, host 1..253, charset
`[A-Za-z0-9._-]`, sin empezar por `.`, sin `..`. Máximo 8 direcciones.

Direcciones «privadas» (confirmación explícita al importar, §3.3):
`localhost`, `*.local`, y IPv4 con primer octeto 0, 10, 127 o ≥224;
172.16–31; 192.168; 169.254; 100.64–127 (CGNAT); 192.0.x; 198.18–19.
Un nombre DNS no se clasifica (no se resuelve al importar) y un host IPv4
con octetos fuera de 0..255 cuenta como privado.

---

## 3. Tarjeta de contacto v2 y bundle de preclaves v2

### 3.1 Bundle de preclaves v2 `[FINAL 5D]` (formato de 4A, intacto en 5D)

Serialización `bundle.toBytes()` = `Wire` de 8 campos, **1768 B** totales:

| # | Campo | Tamaño |
|---|---|---|
| 0 | identityKey (Ed25519 pk) | 32 |
| 1 | kemPublicKey (ML-KEM-1024 pk) | 1568 |
| 2 | x25519PublicKey | 32 |
| 3 | generation (int64BE, ≥1) | 8 |
| 4 | issuedAtMillis (int64BE) | 8 |
| 5 | expiresAtMillis (int64BE) | 8 |
| 6 | bundleId (aleatorio) | 16 |
| 7 | signature (Ed25519) | 64 |

Firma sobre:
`Wire("NEXUS/v2/prekey", identityKey, kemPk, xPk, long(generation),
long(issuedAt), long(expiresAt), bundleId)` con la clave de identidad.

Parseo estricto: `Wire.split(maxFields=8, maxFieldBytes=1568)`; tamaños
exactos de la tabla; `generation ≥ 1`; `expiresAt > issuedAt`;
`expiresAt − issuedAt ≤ 14 días` (`LIFETIME_MILLIS = 14·24·3600·1000`).
La firma **no** se verifica en `fromBytes`: la verifica el llamante
(`isAuthentic()`), p. ej. la tarjeta y `initiate`.

Bundle legacy v1 (solo lectura/migración): `Wire(identityKey32, kemPk1568,
xPk32, signature64)` = 1712 B, firma sobre
`Wire("NEXUS/v1/prekey", identityKey, kemPk, xPk)` `[CLON]`. Parseable para
conservar historial, **nunca usable** para sesión nueva (`isLegacy` =
generation < 1; en v1 generation=0, fechas=0, bundleId vacío).

Usabilidad `isUsableAt(now)` (v2): `bundleId` de 16 B;
`issuedAt ≤ now + 5 min`; `expiresAt > now`;
`1 ≤ expiresAt − issuedAt ≤ 14 días`.

Creación: ML-KEM-1024 + X25519 frescos, `issuedAt = ahora`,
`expiresAt = issuedAt + 14 días`, `bundleId` aleatorio 16 B, generación =
contador persistente monótono (`prekeyGen` en el Vault, sobrevive a restore
`[DISEÑO 4]`; clave/encoding exactos en el Vault `[NO CONFIRMADO]`).

Rotación/borrado `[DISEÑO 4]`: al aceptar una sesión contra el bundle
vigente se genera uno nuevo para tarjetas futuras y el usado se marca
`deleteAfter = ahora + 48 h`; su privada se borra a las 48 h o al caducar,
lo primero. Nunca más de 3 bundles guardados ni ninguno caducado (poda al
cargar/arrancar/`myCard`/INIT). Rotación también por edad >7 días en
`myCard`/`start`. El formato persistido de la lista de preclaves y de
`deleteAfter` no está en finales `[NO CONFIRMADO]` (el clon guardaba
`Wire(Wire(long(createdAt), localPrekeys)...)`; 4A lo cambió).

Privadas locales `LocalPrekeys.toBytes()` =
`Wire(bundle.toBytes(), kemPrivateKey, x25519Private32)` `[FINAL 5D]`
(sin validación de tamaños al parsear en el final; dk ML-KEM 3168 B ⇒
total 4980 B). Solo dentro del Vault cifrado; **no** viaja en backup (§11).

### 3.2 Tarjeta v2 `[FINAL 1B]`

Bytes = `Wire` de 8 campos:

| # | Campo | Tamaño |
|---|---|---|
| 0 | versión = un byte `0x02` | 1 |
| 1 | alias UTF-8 (≤64 **caracteres** al emitir/parsear) | variable |
| 2 | bundle.toBytes() (§3.1) | 1768 |
| 3 | direcciones: `Wire(utf8(dir1), ...)` anidado | variable |
| 4 | issuedAtMillis int64BE | 8 |
| 5 | expiresAtMillis int64BE | 8 |
| 6 | generation int64BE (≥1) | 8 |
| 7 | signature Ed25519 | 64 |

Total = `1889 + |alias_utf8| + Σ(4+|dir_i|)` bytes. Ejemplo: alias de 3 B y
una dirección `relay:example.org:9000` (22 B) ⇒ 1918 B.
Texto: `nexus2:` + Base64url sin relleno. QR: `NEXUS2:` + Base45.
(1918 B ⇒ ≈2558 caracteres Base64url / ≈2877 Base45 + prefijo.)

Firma de tarjeta sobre:
`Wire("NEXUS/v2/card", [0x02], utf8(alias), bundle.toBytes(),
Wire(direcciones...), long(issuedAt), long(expiresAt), long(generation))`
con la clave de identidad. Es decir, los campos 0–6 con la etiqueta de
dominio delante, todo con prefijos `Wire`.

Emisión `[FINAL 1B]` + `[DISEÑO 1B/4]`: alias truncado a 64 caracteres;
direcciones deduplicadas, filtradas a válidas, máximo 8; vida de tarjeta
**30 días**, pero caduca como mucho cuando caduca su bundle `[DISEÑO 4]`
(la fórmula exacta de `myCard()` no está en finales `[NO CONFIRMADO]`);
generación = contador persistente (`cardState` en Vault) que **solo sube
cuando cambia el contenido** (alias/preclaves/direcciones) o la tarjeta
caduca. Desde 5C la tarjeta ya no incluye IPs LAN salvo interruptor
«publicar IP local» (defecto: no) `[DISEÑO 5C]` — cambia el contenido
firmado, luego sube la generación.

Parseo `[FINAL 1B]`: se distingue v2 por 8 campos y campo0 = `[0x02]`;
fechas/generación de 8 B exactos; `generation ≥ 1`;
`expiresAt > issuedAt`; vida ≤ **366 días**; direcciones validadas (§2.4:
≤8, válidas); firma del bundle auténtica **y** firma de tarjeta válida
(sobre el alias ya truncado a 64 caracteres). Límites de parseo estrechos
desde fase 2 (`maxFields=8, maxFieldBytes=8192`; direcciones
`maxFields=8, maxFieldBytes=128`) `[DISEÑO 2]`.

Tarjeta v1 legacy: `Wire(utf8(alias), bundle, Wire(direcciones))`, prefijos
`nexus1:`/`NEXUS1:`; solo el bundle va firmado, alias/rutas sin autenticar.

### 3.3 Política de importación `[DISEÑO 1B]`, `[FINAL 1B]` test

- Generación menor que la máxima vista para ese contacto (guardada en
  `cardGen/<contactId>`, sobrevive al borrado del contacto) ⇒ rechazo.
  Misma generación con contenido distinto (alias/direcciones/bundle) ⇒
  rechazo. Idéntica ⇒ no-op.
- Caducada (`expiresAt ≤ ahora`) o emitida >24 h en el futuro ⇒ rechazo.
- Bundle no usable (§3.1) en tarjeta directa ⇒ rechazo pidiendo tarjeta
  nueva `[DISEÑO 4]`.
- v1 nunca sustituye a una v2; v1 para contacto nuevo se acepta marcada
  «antigua»; v1 sobre v1 se acepta.
- Si alias/rutas/preclaves cambian en un contacto **verificado**: se acepta
  pero se suspende `verified` y se avisa; hay que reconfirmar la huella.
- Direcciones privadas (§2.4): la UI importa primero con
  `allowPrivateAddresses=false`; si las hay, error `PRIVATE_ADDRESSES:...`
  y confirmación explícita del usuario listándolas.
- Tarjeta recibida dentro de un grupo: solo crea el contacto si no existía,
  nunca sustituye (§12).
- La propia tarjeta (mismo contactId) se rechaza `[CLON]`.

Los encodings exactos de `cardGen/`, `cardState` en el Vault son estado
local: Lite puede definir los suyos **salvo** que deban sobrevivir a un
backup/restore cruzado con Android (el backup incluye el snapshot del
Vault, §11) — entonces deben coincidir. `[NO CONFIRMADO]`

---

## 4. Frames de mensajería y payloads de sesión

Frame = 1 byte de tipo + cuerpo. Viaja como blob opaco por relé/malla o
dentro de un frame TCP con prefijo de longitud (§9.1).

| Tipo | Nombre | Cuerpo |
|---|---|---|
| 1 | FRAME_INIT | `Wire(initiation.toBytes(), sessionPacket)` |
| 2 | FRAME_DATA | `sessionPacket` crudo (§7) |

`[CLON]` para los valores; el manejo actual (FrameResult, cuotas,
anti-replay) es `[DISEÑO 2/4/5D]`: el resultado distingue aceptado-y-
persistido / duplicado / rechazado-inválido / desconocido / error interno
(nombres vistos en tests finales: `AcceptedPersisted`, `Duplicate`,
`RejectedInvalid`, y `RejectedUnknown` en diseño 5D; enum completo
`[NO CONFIRMADO]`). Solo «consumido» (persistido o duplicado ya persistido)
produce ACK 1 en TCP directo y borrado en relé (§9.4); el resto deja el
blob en el relé / en el outbox del emisor.

Payload dentro del paquete de sesión descifrado: 1 byte de tipo + cuerpo.

| Tipo | Nombre | Cuerpo exacto |
|---|---|---|
| 1 | TEXT | texto UTF-8 crudo (sin Wire). 1..16 000 caracteres al enviar y al recibir `[CLON]`+`[DISEÑO 2]` |
| 2 | RECEIPT | `Wire(messageId16, [estado])`; estado 1 = entregado, 2 = leído (cualquier otro valor se trata como entregado en el clon) `[CLON]` |
| 3 | GROUP_TEXT | clon: `Wire(groupId16, long(epoch), utf8(texto))`; desde fase 3 lleva además hash del estado (16 B) — **orden/formato exactos `[NO CONFIRMADO]`**, §12 |
| 4 | GROUP_UPDATE | `GroupState.toBytes()` (§12) |
| 5 | REKEY_OFFER | payload de §7.3 `Wire(long(epoch), kemPk1568, xPk32)` `[DISEÑO 4B]`+`[FINAL 4B]` test |
| 6 | REKEY_ACCEPT | `Wire(long(epoch), kemCt1568, xPk32)` |
| 7 | REKEY_CONFIRM | `Wire(long(epoch), [rol], mac32)`; rol 1 = confirm, 2 = ack (§7.3) |

El `messageId` de un TEXT es el de la cabecera del paquete (§7.1), no va en
el payload; el recibo lo referencia. IDs de mensaje de grupo: el emisor usa
un id aleatorio local para su historial, pero cada copia pairwise lleva su
propio `messageId` de cabecera `[CLON]` (los recibos de grupo no constan).

Outbox/entrega `[CLON]` + fases: se intenta TCP directo a las direcciones
`tcp:` de la tarjeta (timeout 2,5 s) y luego PUT al relé (§9) con TTL
`relayTtlHours` (defecto 24 h, política 1..168 h); copia a malla ≤128 KiB
con republicación cada 12 h. Backoff exponencial por contacto
(3 s ≪ intentos, tope 5 min). El frame INIT se reenvía tal cual hasta que
un paquete del par autentica (entonces la sesión deja de llevar INIT);
expiración del outbox a los 7 días. Límites fase 2: outbox ≤1024 ítems /
16 MiB (solo bloquea envíos nuevos del usuario), historial ≤500 mensajes y
8 MiB de texto por conversación, contactos ≤1024, grupos ≤128,
sesiones ≤8/contacto y ≤256 globales `[DISEÑO 2]`.

---

## 5. Establecimiento de sesión: sealed sender 5D1

### 5.1 Iniciación sellada `[FINAL 5D]`

`Initiation.toBytes()` = `Wire` de 6 campos, **1904 B** totales:

| # | Campo | Tamaño |
|---|---|---|
| 0 | ephemeralX25519 (pk efímera del iniciador) | 32 |
| 1 | kemCiphertext (ML-KEM-1024 ct contra el bundle) | 1568 |
| 2 | bundleGeneration int64BE | 8 |
| 3 | bundleId | 16 |
| 4 | sealedNonce (nonce Kalyna) | 64 |
| 5 | sealedCiphertext (ciphertext‖tag) | 192 |

Parseo: `Wire.split(maxFields=6, maxFieldBytes=1568)`, tamaños exactos.
El formato antiguo en claro (4A: 7 campos identidad/efímero/ct/fecha/
generación/id/firma) **no se parsea**: corte limpio, sin lectura dual.

Interior sellado (plaintext de la envoltura, 116 B):
`Wire(identityKey32, long(createdAtMillis), signature64)`, enmarcado
Kalyna a 128 B + tag 64 = 192 B de `sealedCiphertext`.

Derivación de la envoltura:

```
coreHash    = SHA-512( Wire("NEXUS/v3/sealed-sender", bundleId,
                            long(bundleGeneration), ephemeralX25519, kemCt) )  // 64 B
envelopeKey = HKDF-SHA512(ikm = kemSecret32 ‖ dh32, salt = coreHash,
                          info = "NEXUS/v3/sealed-sender-key", L = 64)
sealed      = KalynaGcm.encrypt(envelopeKey, aad = coreHash, interior, nonce aleatorio 64)
```

donde `kemSecret` = encapsulación ML-KEM contra `bundle.kemPublicKey` y
`dh` = X25519(efímera privada, bundle.x25519PublicKey). DH todo cero o
excepción de orden pequeño de BC ⇒ rechazo en ambos lados.

Transcript y firma de iniciación:

```
transcript = SHA-512( Wire("NEXUS/v3/transcript", responderBundle.toBytes(),
                           initiatorIdentityKey, ephemeralX25519, kemCt,
                           long(createdAtMillis), long(bundle.generation),
                           bundle.bundleId) )                     // 64 B
signature  = Ed25519_sign(initiatorIdentity,
                          Wire("NEXUS/v3/init-sealed", transcript))
```

### 5.2 Raíz de sesión v3 `[FINAL 5D]` (derivación de 4B)

```
material = HKDF-SHA512(ikm = kemSecret32 ‖ dh32, salt = transcript,
                       info = "NEXUS/v3/root", L = 240)
chainA        = material[0..64)
chainB        = material[64..128)
sessionId     = material[128..144)          // 16 B
mailboxSecret = material[144..176)          // 32 B
rootKey       = material[176..240)          // 64 B, raíz del ratchet de épocas
```

Iniciador: send=chainA, recv=chainB. Receptor: send=chainB, recv=chainA.
`createdAtMillis` de la sesión = hora de creación de la iniciación (en
ambos lados).

Versiones anteriores (solo para no confundirlas; **no** se negocian):
v1 `[CLON]` transcript `NEXUS/v1/transcript` sin generación/id, firma
`NEXUS/v1/init`, raíz `NEXUS/v1/root` L=176 (sin rootKey). 4A `[FINAL 4]`
transcript `NEXUS/v2/transcript` con generación/id, firma `NEXUS/v2/init`,
raíz `NEXUS/v2/root` L=176. Una app 4B/5D no abre sesiones iniciadas por
4A ni al revés; las sesiones ya abiertas siguen hasta caducar.

### 5.3 Aceptación: orden de comprobaciones `[FINAL 5D]`

1. La iniciación nombra exactamente este bundle (generación e id) y el
   bundle no está pasado de gracia: `expiresAt > ahora − 48 h`; si no,
   `BAD_SIGNATURE`.
2. Desencapsular ML-KEM + DH X25519 con la privada del bundle; DH cero /
   orden pequeño / error KEM ⇒ `MALFORMED`.
3. Abrir la envoltura (§5.1); fallo AEAD ⇒ `BAD_SIGNATURE`. Interior:
   `Wire.split(maxFields=3, maxFieldBytes=64)`, campos 32/8/64 exactos.
4. Frescura: `createdAt ≤ ahora + 5 min` y `createdAt ≥ ahora − 72 h`;
   si no, `MESSAGE_EXPIRED`.
5. El bundle era usable en `createdAt` (§3.1); si no, `BAD_SIGNATURE`.
6. Firma Ed25519 sobre el transcript v3 válida; si no, `BAD_SIGNATURE`.

En `Messenger` además `[DISEÑO 4/5D]`: cuota previa a autenticar global
120 iniciaciones/hora (el contacto aún no se conoce); tras autenticar,
tope de sesiones por contacto (8) y anti-replay persistente `initSeen/`
(§6); remitente desconocido ⇒ se avisa por huella y el frame se devuelve
como desconocido (queda en el relé por si se añade el contacto); la sesión
entrante **no se persiste hasta que el primer paquete autentica** y el
`sessionId` de ese paquete debe coincidir con el derivado `[CLON]`+`[DISEÑO 2]`;
al aceptar se rota el bundle (§3.1) y el receptor ofrece época nueva de
inmediato (§7.3).

Al iniciar `[FINAL 5D]`: bundle auténtico (firma) o `BAD_SIGNATURE`;
usable ahora o `SESSION_EXPIRED`.

### 5.4 Etiquetas de buzón de sesión `[CLON]`/`[FINAL 4B]`

```
tag(label, t) = HKDF-SHA512(ikm = mailboxSecret32, salt = vacío,
                            info = "NEXUS/v1/mailbox/" + label + "/" + (t / 86400000),
                            L = 16)
```

`t/86400000` = división entera de milisegundos Unix (días UTC desde epoch),
en decimal ASCII sin relleno. Dirección: el iniciador envía a label `"r"` y
recibe en `"i"`; el receptor al revés. Al enviar se usa solo el día actual;
al recoger, día actual y anterior. El INIT va al buzón de iniciación del
destinatario (§1.2), no a etiqueta de sesión.

---

## 6. Frescura y anti-replay (resumen)

| Objeto | Regla | Fuente |
|---|---|---|
| Bundle preclaves | vida ≤14 d; usable: emitido ≤5 min futuro, no caducado | `[FINAL 5D]` |
| Iniciación | creada ≤5 min futuro, edad ≤72 h; bundle usable al crearla; gracia de bundle caducado 48 h | `[FINAL 5D]` |
| Anti-replay INIT | cada iniciación aceptada deja su hash en el Vault (`initSeen/`) durante su ventana de validez; repetirla tras borrar sesión/contacto o restaurar no crea sesión nueva (`Duplicate`). Va en el backup. **Qué se hashea exactamente y el encoding del valor `[NO CONFIRMADO]`** | `[DISEÑO 4]` |
| Cuotas INIT | 120/h global antes de autenticar (5D); antes 30/contacto/h + 120/h global | `[DISEÑO 2/5D]` |
| Tarjeta v2 | vida emitida 30 d (≤ bundle), parseo ≤366 d, import: caducada o >24 h futura ⇒ rechazo, generación anti-rollback | §3 |
| Paquete de sesión | `expiresAt` en cabecera: pasado ⇒ rechazo; TTL reclamado >7 d + 5 min ⇒ rechazo; sesión >14 d al abrir ⇒ rechazo; sellar solo si edad ≤ política de rekey (defecto 7 d) | `[FINAL 4B]` |
| Contador de sesión | anti-replay por cadena: contador < siguiente solo abre con clave saltada almacenada (≤64); salto >64 ⇒ rechazo (§7.2) | `[FINAL 4B]` |
| Relé FETCH2/DELETE2 | timestamp ±5 min; nonce 16 B de un solo uso por etiqueta, recordado 10 min | `[FINAL 2]` |
| CLAIM relé | caducidad futura y ≤31 d desde ahora | `[FINAL 2]` |
| Grupo | epoch estrictamente creciente; mensaje con epoch/hash de estado viejos ⇒ rechazo | `[DISEÑO 3]` |

Reloj: todo lo anterior asume reloj en hora (en el PIII, NTP recomendado
`[DISEÑO lite]`). No hay negociación de versión en ningún formato: los
cortes son limpios por actualización simultánea.

---

## 7. Sesión y ratchet de épocas 4B

### 7.1 Paquete de sesión `[FINAL 4B]`

```
header(51) ‖ nonce(64) ‖ ciphertext‖tag(64)
header = "NX" ‖ 0x01 ‖ sessionId(16) ‖ messageId(16) ‖ counter int64BE ‖ expiresAtMillis int64BE
AAD    = header ‖ ceros hasta 64 B
```

- `messageId` aleatorio 16 B por paquete. `counter` por cadena de envío,
  desde 0, +1 por paquete sellado (incluidos control y confirmación
  pendiente, cada cadena con su contador).
- Clave de mensaje y avance de cadena (HKDF-SHA512, sal vacía):
  `messageKey = HKDF(chain64, info="NEXUS/v1/message-key", 64)`;
  `nextChain  = HKDF(chain64, info="NEXUS/v1/next-chain", 64)`.
  La clave de mensaje es de un solo uso; la cadena anterior se borra.
- TTL por defecto/máximo al sellar: 7 días (`ttlMillis ∈ 1..7d`).
- Tamaño total = `179 + bucket` con bucket de §8.3; mínimo actual
  **691 B** (bucket 512). Antes de 5C el mínimo era 243 B.
- El `sessionId` va en claro y constante por sesión (residuo 5D2, §15).

Apertura: tamaño ≥ 51+64+128; magic/versión exactos; `sessionId` igual al
de la sesión (comparación en tiempo constante); contador ≥0; sesión
≤14 días; no caducado; TTL reclamado ≤7 d + 5 min. Después se prueba, en
orden, cadena **pendiente → actual → anterior** (una época retenida) y solo
se confirma el estado que autentica; un paquete de hace dos épocas ya no
abre aunque su TTL siga vivo.

### 7.2 Fuera de orden y replay `[FINAL 4B]`

Por cadena de recepción (`next` = siguiente contador esperado, claves
saltadas ≤64):

- `counter < next`: solo abre si hay clave saltada guardada para ese
  contador; al abrir se consume y se borra. Sin clave ⇒ `REPLAY`.
- `counter ≥ next`: si `counter − next > 64` ⇒ `TOO_FAR_AHEAD`. Se derivan
  las claves intermedias como saltadas sobre una copia y **solo se
  confirma el avance si el AEAD autentica** (un paquete forjado no
  desincroniza). Al confirmar, las saltadas se recortan a las 64 más
  recientes.
- Errores: `MALFORMED`, `WRONG_SESSION`, `MESSAGE_EXPIRED`,
  `SESSION_EXPIRED`, `REPLAY`, `TOO_FAR_AHEAD`, `BAD_SIGNATURE`,
  `AUTHENTICATION_FAILED` `[CLON]` enum.

### 7.3 Ratchet de épocas híbrido `[FINAL 4B]`

Cadencia: época nueva cada **100 mensajes o 24 h** de época, lo que ocurra
antes, al enviar texto (1:1 o grupo); un solo pendiente por sesión, que
caduca a los 7 días. Al aceptar una iniciación, el receptor ofrece época
nueva de inmediato (su contribución efímera entra en la raíz; el primer
mensaje sigue bajo la raíz del handshake).

Oferta (payload tipo 5, sellado con la cadena actual):
`Wire(long(epoch+1), kemPk1568, xPk32)` = 1620 B de payload.
Las privadas efímeras quedan en el estado pendiente persistido.

Aceptación (tipo 6, sellada con la cadena actual del aceptante):
`Wire(long(epoch), kemCt1568, xPk32)`, encapsulando al KEM ofrecido y con
efímero X25519 propio. Derivación en ambos lados:

```
offerHash  = SHA-512(kemPk ‖ xPk)                                  // crudo, sin Wire
transcript = SHA-512( Wire("NEXUS/v3/ratchet-transcript", sessionId,
                           long(epoch), offerHash, kemCt, accepterXPk) )
secret     = kemSecret32 ‖ dh32
newRoot    = HKDF(secret, salt = rootAnterior64,
                  info = Wire("NEXUS/v3/ratchet-root", sessionId,
                              long(epoch), transcript), L = 64)
material   = HKDF(newRoot, salt = transcript,
                  info = "NEXUS/v3/epoch-chains", L = 128)
chainA/B   = material[0..64) / [64..128)   // iniciador envía A, receptor envía B
```

Confirmación (tipo 7): el oferente sella **con la cadena pendiente**
(`sealPending`, contador de la cadena nueva desde 0)
`Wire(long(epoch), [1], mac32)` con
`mac = HKDF(root, salt=transcript, info="NEXUS/v3/confirm/1", 32)`
(el rol va en decimal ASCII dentro de la etiqueta). El aceptante, al
autenticar ese paquete, cambia a la época nueva y responde ack tipo 7
sellado ya con su cadena nueva: `Wire(long(epoch), [2], mac)` con
`info="NEXUS/v3/confirm/2"`. El oferente cambia a la época nueva al
autenticar el primer paquete de la cadena nueva (el ack, en el flujo
normal). Hasta el cambio se sigue hablando con las cadenas actuales.

Reglas de rechazo/robustez `[FINAL 4B]`:

- Oferta: campos/tamaños exactos (`maxFields=3, maxFieldBytes=1568`);
  epoch exactamente `actual+1` (menor o mayor ⇒ ignorar); DH cero / orden
  pequeño / error KEM ⇒ ignorar sin tocar estado.
- Ofertas simultáneas: el iniciador de la sesión conserva el rol de
  oferente; el otro abandona su oferta y acepta. Oferta duplicada (mismo
  epoch, ya aceptada) ⇒ reenvía la **misma** aceptación byte a byte.
- Aceptación: epoch = pendiente propio; duplicada (ya derivada) ⇒ ignorar;
  manipulada (DH cero, tamaños) ⇒ ignorar conservando el pendiente genuino.
- Confirmación: `Wire` 3 campos 8/1/32, epoch = época ya cambiada, MAC
  comparado en tiempo constante; rol 1 ⇒ devolver ack; rol 2 ⇒ fin
  (se borra el transcript de confirmación); cualquier otro rol con MAC
  válido para ese rol se trata como ack en el código final (el MAC liga el
  rol, así que no es forjable sin la raíz).
- Al cambiar de época: la cadena de recepción anterior se retiene una
  época; la de envío anterior y las privadas efímeras se borran;
  `epochMessages` vuelve a 0 y cuenta paquetes de la cadena actual
  (enviar con `seal` y abrir en cadena actual; la confirmación pendiente
  no cuenta).

Grupos: el texto de grupo viaja por sesiones pairwise; el ratchet aplica
por miembro sin cambiar el formato de grupo.

### 7.4 Export de sesión (persistencia local) `[FINAL 4B]`

`export()` = `Wire` de **17 campos**:
`sessionId16, sendChain64, recvChain64, mailboxSecret32, [initiator?1:0],
long(createdAt), long(sendCounter), long(recvNext), skipped,
long(epoch), root64, long(epochStartedAt), long(epochMessages),
prevRecv|∅, pending|∅, confirmTranscript|∅, lastAccept|∅` donde

- `skipped` = concatenación cruda de entradas `long(counter)‖clave64`
  (72 B cada una, ≤64).
- `prevRecv` = `Wire(recvChain64, long(next), skipped)`.
- `pending` = `Wire(long(epoch), long(createdAt), [offerer], kemPriv|∅,
  xPriv|∅, transcript64, newRoot|∅, Wire(sendChain64,long(counter))|∅,
  prevRecv-formato|∅)` (9 campos).
- `lastAccept` = `Wire(long(epoch), acceptPayload)`.

`restore` valida tamaños exactos, contadores ≥0, saltadas ≤64 con contador
< `next`, epoch ≥0, etc. (`maxFields=17, maxFieldBytes=16 KiB`). El export
legacy de 9 campos (4A) se lee migrando con raíz
`HKDF(mailboxSecret, salt=sessionId, info="NEXUS/v3/legacy-root", 64)` y
época 0. Es formato **local** (Vault): Lite solo debe coincidir si comparte
vault/backup con Android; si no, puede definir el suyo, pero debe persistir
equivalente: cadenas, contadores, saltadas, raíz, pendiente con privadas
efímeras y transcript de confirmación, o el ratchet se rompe al reiniciar.

En el Vault la sesión se guardaba `[CLON]` como
`session/<hex sessionId>` → `Wire(utf8(contactId), export, initBytes|∅)`;
si 4B/5D cambiaron esa envoltura, `[NO CONFIRMADO]`.

---

## 8. Padding 5C y polling

### 8.1 Buckets `[FINAL 5C]`

`PaddingPolicy.bucketFor(plaintextBytes)`: mínimo = 4 + plaintext; escalera
**512, 1024, 2048, 4096, 8192, 16384, 32768, 65536**; por encima, múltiplos
de 65536. El enmarcado Kalyna (§1.1) se rellena con ceros hasta el bucket.

Aplicación: paquetes de sesión al sellar (`Session.seal`/`sealPending`),
con el bucket calculado sobre el payload completo (tipo + cuerpo)
`[DISEÑO 5C]`; el call-site exacto no está en finales `[NO CONFIRMADO]`,
pero el test final fija la semántica de `KalynaGcm.encrypt(...,
padBucketBytes = bucketFor(n))`. Vault, backup y envoltura sealed-sender
**no** usan buckets (defecto 64). Compatibilidad: un lector antiguo acepta
cualquier múltiplo de 64, así que 5C y pre-5C se abren mutuamente; Lite
debe **emitir** con bucket y **aceptar** cualquier múltiplo de 64 válido.

Ejemplos: TEXT corto, RECEIPT y REKEY_CONFIRM ⇒ bucket 512, paquete 691 B.
REKEY_OFFER/ACCEPT (payload 1621 B con tipo) ⇒ bucket 2048, paquete
2227 B. Texto de 16 000 caracteres ASCII (payload 16 001) ⇒ bucket 16384.

### 8.2 Polling `[FINAL 5C]`

Espera aleatoria uniforme 2,5–6 s entre pasadas de relé
(`2500 + fracción·3500` ms, fracción ∈ [0,1)), orden de relés y buzones
barajado cada pasada `[DISEÑO 5C]`. Enviar/recibir despierta al instante.
No es formato, pero Lite debe replicarlo (metadatos y latencia semirreal).

---

## 9. Relé v2 y transporte TCP

### 9.1 Framing TCP `[FINAL 2]`

Cada mensaje TCP: `int32BE(longitud) ‖ bytes`. La longitud declarada se
comprueba **antes** de reservar: frame de mensajería ≤ **256 KiB** en
listener directo y en `handleFrame`; techo absoluto de `Frames.read`
20 MiB (respuestas de relé/backup usan topes menores, §9.3). Longitud
negativa o mayor que el tope ⇒ error de conexión. Sin TLS: TCP plano, el
cifrado es E2E.

Listener directo: por cada frame responde 1 byte ACK (1 = consumido/
persistido o duplicado, 0 = no) y sigue leyendo en la misma conexión.
Límites: 32 conexiones simultáneas, 4 por IP, 256 frames y 60 s por
conexión, `soTimeout` 15 s `[FINAL 2]`. El cliente directo manda un frame
y espera el ACK (timeout de conexión/lectura 4 s por defecto, 2,5 s en
entrega Messenger `[CLON]`).

### 9.2 Comandos del relé `[FINAL 2]`

Petición = `cmd(1) ‖ tag(16) ‖ ...`, dentro del framing §9.1. Respuesta =
`status(1) ‖ ...` también enmarcada; status 0 = ok, 1 = error/rechazo,
2 = solo GET v1 muerto. Petición <17 B ⇒ status 1. Tag = 16 B de etiqueta
de buzón (§1.2, §5.4 o §11).

| Cmd | Nombre | Petición tras `cmd‖tag` | Respuesta tras status 0 |
|---|---|---|---|
| 1 | PUT | `int32BE(ttlSegundos) ‖ blob` | — |
| 2 | GET (v1 destructivo) | — | siempre status **2**, nunca drena |
| 3 | FETCH (v1) | — | `Wire(blob...)`; solo tags **sin claim** (fragmentos de backup); con claim ⇒ status 1 |
| 4 | CLAIM | `kind(1) ‖ owner32 ‖ long(expiryMillis) ‖ relayIdLen(1) ‖ relayId ‖ sig64` | — |
| 5 | FETCH2 | `long(afterSeq) ‖ int32BE(limitBytes) ‖ long(tsMillis) ‖ nonce16 ‖ relayIdLen(1) ‖ relayId ‖ sig64` | `Wire(long(nextCursor), [hasMore], Wire(long(seq), blob)...)` |
| 6 | DELETE2 | `long(tsMillis) ‖ nonce16 ‖ relayIdLen(1) ‖ relayId ‖ count int16BE ‖ long(seq)×count ‖ sig64` | `int32BE(borrados)` |

Tamaños: PUT = 21+|blob|; CLAIM = 123+|relayId|; FETCH2 = 118+|relayId|;
DELETE2 = 108+|relayId|+8·count. `relayId` = UTF-8 de `"host:puerto"` tal
como figura en la dirección del cliente; su longitud va en 1 byte (sin
signo al leer). Si el servidor tiene `relayId` público configurado, el
firmado debe nombrarlo exactamente; si está vacío, acepta cualquiera
(firmado igualmente).

Firmas Ed25519 del propietario (clave de identidad) sobre `Wire`:

```
CLAIM:   Wire("NEXUS/v2/relay-claim",  tag, [kind], owner, long(expiry), relayId)
FETCH2:  Wire("NEXUS/v2/relay-fetch",  tag, long(afterSeq), int(limitBytes),
              long(ts), nonce, relayId)
DELETE2: Wire("NEXUS/v2/relay-delete", tag, long(ts), nonce, relayId,
              long(seq1), ..., long(seqN))
```

### 9.3 Semántica del servidor `[FINAL 2]`

- **PUT** sin autenticar (cualquiera deposita): TTL recortado a
  1..`maxTtlSeconds` (defecto 90 días); blob 1..8 MiB; por tag ≤256 blobs;
  total ≤256 MiB; tags distintos ≤4096. Cada blob recibe `seq` global
  monótona creciente (desde 1) y caducidad `ahora + ttl`. Persistencia
  opcional en disco: archivo `<tagHex>_<expiresAt>_<seq>.blob` y claims
  `<tagHex>.claim` = `Wire(owner32, long(expiry), [inbox?1:0])`.
- **CLAIM**: kind 0 = inbox, 1 = sesión. Caducidad futura y ≤31 días.
  Kind 0 verificable: `tag` debe ser el inbox derivado de `owner` (§1.2);
  un claim inbox válido **desplaza** un claim de sesión ajeno sobre ese tag
  (anti-squatting); en cualquier otro caso, un claim vivo de otro owner no
  se puede desplazar. Reclamar lo propio renueva; el flag inbox se conserva
  si ya era inbox del mismo owner. Claims ≤8192.
- **FETCH2**: exige claim vivo, firma del owner, `|ahora − ts| ≤ 5 min`,
  nonce no usado antes para ese tag (se recuerda 10 min; ≤16384 nonces) y
  relayId correcto si está configurado. Presupuesto de página =
  `limitBytes` recortado a 64 KiB..4 MiB; se incluyen blobs con
  `seq > afterSeq` en orden, **el primero siempre** aunque supere el
  presupuesto, y se para antes de superarlo con los siguientes.
  `nextCursor` = seq del último incluido (o `afterSeq` si ninguno);
  `hasMore` si quedan más. No borra nada.
- **DELETE2**: misma autorización que FETCH2; `count ≤ 512`; borra
  exactamente los seqs pedidos que existan y devuelve cuántos. Sin caja
  para el tag ⇒ ok con 0 borrados.
- **FETCH v1**: solo tags sin claim (backup); devuelve todos los blobs.
- Purga en cada petición: blobs caducados, claims caducados, nonces
  vencidos. Rate limit por IP: 600 peticiones/min, 300 PUT/min (ventana
  fija); 64 conexiones, 8 por IP, 512 frames y 60 s por conexión;
  frame de petición ≤ `maxBlobBytes + 4096`.

Cliente `[FINAL 2]`: nonce aleatorio 16 B por FETCH2/DELETE2; topes de
respuesta: FETCH2 ≤ 4 MiB + 64 KiB, FETCH backup ≤ 9 MiB, resto ≤ 64 KiB;
timeout 4 s (8 s FETCH2/DELETE2). Qué tags reclama el cliente y con qué
caducidad (inbox propio kind 0, etiquetas de sesión kind 1, renovación)
está en `Messenger` y no en finales: `[NO CONFIRMADO]` en detalle; el
diseño 1/2 implica reclamar inbox + tags de sesión propios antes de
FETCH2 y renovar antes de caducar.

### 9.4 Flujo de recogida (ACK hasta recibo E2E) `[DISEÑO 1/2]`

Poll: por cada relé y tag propio (inbox + sesiones día actual/anterior),
FETCH2 paginado desde el cursor guardado; cada blob pasa a `handleFrame`;
solo los seqs **consumidos** (persistidos o duplicados) se borran con
DELETE2; desconocidos/rechazados quedan en el relé hasta su TTL. El cursor
persistido por relé/tag y su encoding son estado local `[NO CONFIRMADO]`.
Esto, más el ACK TCP, es el «ACK hasta recibo E2E»: el emisor conserva el
frame en outbox hasta ACK de transporte o recibo de sesión según el camino
(el recibo TEXT tipo 2 es la confirmación E2E visible).

---

## 10. Vault

### 10.1 Vault Android `[CLON]` + cambios `[DISEÑO 2/3]`

Archivo = `nonce64 ‖ ciphertext‖tag64` de KalynaGcm (§1.1, bucket defecto)
con:

```
vaultKey = HKDF-SHA512(ikm = masterKey64, salt = vacío,
                       info = "NEXUS/v1/vault", L = 64)
aad      = SHA-512("NEXUS/v1/vault-aad")                    // 64 B
plaintext = Wire(utf8(nombre1), valor1, utf8(nombre2), valor2, ...)  // pares
```

Archivo < 64+128 B ⇒ corrupto. El mapa nombre→bytes guarda identidad,
settings, preclaves, contactos, sesiones, chats, grupos, outbox y las
claves de estado de las fases (`cardGen/`, `cardState`, `prekeyGen`,
`initSeen/`, pendientes de grupo…; inventario exacto `[NO CONFIRMADO]`).

Clave maestra: 64 B aleatorios, guardados en `master.key` envueltos con
AES-256-GCM de Android Keystore (alias `nexus_master_wrap`, no exportable):
archivo = `iv12 ‖ ciphertext‖tag128` `[CLON]`. Fase 3: escritura atómica
con fsync+rename también de `master.key` `[DISEÑO 3]`.

Commits `[DISEÑO 2/3]`: escrituras agrupadas por operación (`Vault.batch`,
un solo commit por `handleFrame`); commit con temporal + fsync + rename
**sin borrar el original válido antes** + fsync de directorio best-effort;
contador de generación autenticado dentro del contenido (`vaultGen`,
monótono entre commits y restauraciones; sin ancla externa no detecta
sustitución del archivo entero por una copia antigua). `replaceAll` para
restore: parsea el snapshot entero antes de tocar nada y sustituye, no
mezcla. Encoding exacto de `vaultGen` y de cada entrada: `[NO CONFIRMADO]`
(el clon no los tenía).

Entradas conocidas del clon (pueden haber cambiado): `identity` =
`Wire(id16, semilla32)`; `settings` = `Wire(utf8(alias),
utf8(puertoDecimal), utf8(relays separados por \n), utf8(extraAddresses
por \n))`; `contact/<id>` = `Wire(utf8(alias), cardBytes, [verified],
[viaGroup])`; `chat/<conv>` = `Wire(ChatMessage...)` con ChatMessage =
`Wire(utf8(idHex), [outgoing], utf8(senderId), utf8(texto), long(ts),
[statusOrdinal])`, status: 0 QUEUED, 1 SENT, 2 DELIVERED, 3 READ,
4 EXPIRED, 5 RECEIVED; `group/<idHex>` = `Wire(stateBytes, [left])`
(fase 3 añade pendientes); `outbox` = `Wire(item...)`, item =
`Wire(utf8(contactId), frame, long(expiresAt), utf8(sessionHex), [isInit],
utf8(conversationId), utf8(chatMessageId))`.

### 10.2 Vault de escritorio / Lite `[DISEÑO desktop/lite]` — no es formato actual cerrado

D1 JVM: mismo formato Kalyna-512-GCM, clave maestra derivada de contraseña
con **PBKDF2-HMAC-SHA512, 600 000 iteraciones, sal aleatoria**. Tamaño de
sal, dónde va la cabecera (sal/iteraciones), info HKDF si la hay y nombre
de archivos: **no constan en los diseños leídos** `[NO CONFIRMADO]`; sin eso
Lite no puede abrir un vault D1 ni viceversa.

Lite `[LITE]`: parámetros KDF guardados en cabecera y **calibrados al
crear** (~2–3 s en la máquina destino; en PIII quizá 60–120k iteraciones
PBKDF2-HMAC-SHA512, con suelo mínimo documentado y contraseña larga
exigida). Requisito del diseño: un vault creado en el PIII se abre en el PC
actual y viceversa, y entre builds i686/x86_64/arm64 — luego la cabecera
debe ser un formato versionado único, definido antes de L2, idealmente
compatible con D1 o con migración explícita. Hasta definirlo, esto es un
hueco bloqueante para L2, no un detalle.

---

## 11. Backup NXB2 `[FINAL 3]` (con discrepancia interna, ver aviso)

Aplica a Lite solo si se quiere restaurar/crear backups compatibles con
Android; el diseño Lite no lo exige en v1, pero la frase de recuperación es
la vía de restaurar la identidad primaria (§15).

Frase: 24 caracteres del alfabeto de 32
`0123456789ABCDEFGHJKMNPQRSTVWXYZ` (sin I, L, O, U), mostrada en 6 grupos
de 4 separados por `-` (120 bits). Normalización: mayúsculas y **filtrar**
a caracteres del alfabeto (los demás se descartan, no se mapean: una `O`
tecleada desaparece, no se convierte en `0`).

```
backupId = SHA-512("NEXUS/backup-id"  ‖ ascii(fraseNormalizada))[0..16)
shareTag(i) = SHA-512("NEXUS/backup-tag" ‖ backupId ‖ [i])[0..16)
clave = scrypt(password = utf8(fraseNormalizada ‖ "\0" ‖ password),
               salt32 aleatoria, N, r=8, p=1, dkLen=64)
blob  = nonce64 ‖ KalynaGcm(clave, aad, snapshot).ciphertext‖tag
```

Snapshot = serialización del Vault (§10.1) excluyendo `session/`, `outbox`
y desde fase 3 también `prekeys` `[DISEÑO 3]`. Al restaurar: sustituye el
estado (no mezcla), borra sesiones/outbox/preclaves anteriores y genera
preclaves nuevas con generación mayor (la tarjeta cambia).

Fragmento NXB2 = `Wire` de 7 campos:

| # | Campo | Tamaño |
|---|---|---|
| 0 | `"NXB2"` ASCII | 4 |
| 1 | backupId | 16 |
| 2 | `[k, n, índice]` | 3 |
| 3 | int32BE(|blob|) | 4 |
| 4 | salt | 32 |
| 5 | int32BE(scryptN) | 4 |
| 6 | datos del fragmento (erasure) | ceil(|blob|/k) |

AAD NXB2 = `SHA-512("NEXUS/backup-aad/v2" ‖ backupId ‖ salt ‖ [k,n] ‖
int32BE(longitud) ‖ int32BE(scryptN))` (concatenación cruda tras la
etiqueta). NXB1 legacy: mismo layout con `"NXB1"` y AAD
`SHA-512("NEXUS/backup-aad" ‖ backupId ‖ salt)`; se sigue pudiendo
restaurar, no se crea.

> ⚠️ **Discrepancia interna en el final de fase 3** `[NO CONFIRMADO]`:
> al crear, la longitud que entra en la AAD es `snapshot.size + 128`,
> pero al recuperar es el campo longitud del fragmento, que es
> `|blob| = 128 + enmarcado(snapshot)` y el enmarcado es siempre
> `> snapshot.size` (prefijo de 4 B + redondeo a 64). Tal como está
> escrito el final, crear y recuperar no usarían la misma AAD y la
> recuperación fallaría siempre; el test final de fase 3 espera que
> funcione. Luego `main` difiere del final en este punto (o el final
> tiene un bug corregido al subir). **Lite no debe implementar ninguna de
> las dos variantes sin un vector de backup generado desde `main`.**

Parámetros: defecto k=3, n=5, scryptN=2^15; válido k≤n≤32, índice<n,
scryptN potencia de dos en 2^10..2^20, snapshot ≤16 MiB, longitud de blob
en 192..16 MiB y tamaño de fragmento exacto al parsear. Crear exige ≥3
relés distintos y que se almacenen ≥k fragmentos o no se muestra la frase
`[DISEÑO 3]`. Distribución: fragmento i al relé `i mod nºrelés`, PUT con
TTL 90 días. Recogida: FETCH v1 (tags sin claim) de todos los relés para
índices 0..31, filtrando backupId e índice; recuperación agrupa por
metadatos completos y prueba combinaciones (topes internos 256
combinaciones / 64 variantes) hasta que el AEAD verifica: un fragmento
envenenado no bloquea si quedan k válidos.

Erasure coding `[CLON]`: Reed-Solomon Vandermonde sobre GF(256) con
polinomio `0x11d`, generador 2; el fragmento i evalúa en x=i+1 el polinomio
cuyos coeficientes son los k trozos (con ceros hasta k·ceil(|blob|/k));
decodificar invierte la matriz de Vandermonde de los k índices elegidos.
No hay checksum por fragmento: la integridad la da el AEAD del blob.

---

## 12. Grupos `[CLON]` + `[DISEÑO 2/3]`

Estado firmado por el admin:

```
GroupState.toBytes() = Wire(id16, utf8(nombre≤64), long(epoch),
                            adminKey32, Wire(cardBytes de miembros...),
                            signature64)
firmado = Wire("NEXUS/v1/group", id, utf8(nombre), long(epoch), adminKey,
               Wire(cardBytes...))
```

Total = `144 + |nombre| + Σ(4+|card_i|)`. Epoch inicial 1, +1 por cambio
de membresía; el admin va incluido como miembro con su tarjeta. Límites
fase 2: ≤64 miembros sin duplicados, tamaños exactos id/admin/firma,
update ≤192 KiB; verificación en orden: remitente = admin, firma del
admin, continuidad de epoch/admin y cuota, **después** tarjetas de
miembros. (Si el formato ganó campos en fase 2/3, `[NO CONFIRMADO]`.)

Semántica fase 3 `[DISEÑO 3]`: invitación/reingreso queda **pendiente**
hasta que el usuario acepta; los miembros no se crean como contactos
directos (contacto efímero desde su tarjeta del grupo); cada mensaje de
grupo lleva epoch exacta + hash del estado vigente de 16 B
(`GroupState.stateHash()`; **fórmula y posición en el payload
`[NO CONFIRMADO]`** — el clon llevaba `Wire(groupId, long(epoch), texto)`,
fase 3 rompe ese formato a propósito); epoch vieja o miembros distintos ⇒
rechazo; si el admin sustituye la identidad de un miembro por otra con el
mismo alias, la actualización se bloquea y se avisa. Quien sale/es
expulsado no recibe aviso: simplemente deja de recibir epochs nuevas.
El texto de grupo se cifra por sesiones pairwise a cada miembro (fan-out
local), con el ratchet 4B por miembro.

Para Lite v1 (sin grupos según diseño Lite L6) basta **no romper** nada:
los payloads de grupo desconocidos se ignoran como cualquier tipo no
soportado; pero si Lite comparte identidad/sesiones, los otros clientes
seguirán enviando copias de grupo a sus buzones.

---

## 13. Malla Bluetooth (fuera de Lite v1)

Lite no hace mesh `[DISEÑO lite]`. Se resume para no confundir formatos:
v1 `[CLON]` HELLO/INVENTORY/WANT/BLOBS/BYE con inventario en claro
(tag16‖id8‖ttl32‖hops1 por registro, ≤512, want ≤256, blob ≤128 KiB,
sesión ≤2 MiB, hops ≤8, TTL ≤24 h, id = SHA-256(tag‖blob)[0..8)).
v2 `[DISEÑO 5C]`+`[FINAL 5C]`: sal de sesión 16 B por lado; inventario
≤128 entradas barajadas con solo
`tagProof = SHA-256("NEXUS/v2/mesh-tag"‖salt‖tag)[0..16)` y
`ephemeralId = SHA-256("NEXUS/v2/mesh-blob"‖salt‖id)[0..8)`
(concatenación cruda etiqueta‖sal‖valor); HELLO sin rol de relé;
MAX_WANT 128; reintento con jitter ≤30 s sobre 45 s. El layout exacto de
frames v2 (dónde viaja la sal, registro de inventario) no está en finales
`[NO CONFIRMADO]`. La malla v2 no habla con v1 a propósito.

---

## 14. Constantes de dominio (inventario)

Todas ASCII, usadas como `info` HKDF, dentro de `Wire(...)` firmado/
hasheado, o como prefijo crudo de hash según se indica en cada sección.
**No intercambiar**: la misma cadena en otro contexto es otro protocolo.

| Constante | Uso | Estado |
|---|---|---|
| `NEXUS-ID` | contactId (prefijo crudo SHA-512) | actual |
| `NEXUS-FP-v1` | huella (prefijo crudo) | actual |
| `NEXUS/v1/inbox` | tag de iniciación (prefijo crudo) | actual |
| `NEXUS/v1/prekey` | firma bundle legacy | solo lectura |
| `NEXUS/v2/prekey` | firma bundle v2 | actual |
| `NEXUS/v2/card` | firma tarjeta v2 | actual |
| `NEXUS/v1/transcript`, `NEXUS/v1/init`, `NEXUS/v1/root` | handshake v1 | muerto |
| `NEXUS/v2/transcript`, `NEXUS/v2/init`, `NEXUS/v2/root` | handshake 4A | muerto (sesiones viejas) |
| `NEXUS/v3/transcript`, `NEXUS/v3/init-sealed`, `NEXUS/v3/root` | handshake 5D/4B | actual |
| `NEXUS/v3/sealed-sender`, `NEXUS/v3/sealed-sender-key` | envoltura 5D (AAD/sal e info) | actual |
| `NEXUS/v1/message-key`, `NEXUS/v1/next-chain` | cadena simétrica | actual |
| `NEXUS/v1/mailbox/i/<día>`, `.../r/<día>` | tags de sesión | actual |
| `NEXUS/v3/ratchet-transcript`, `NEXUS/v3/ratchet-root`, `NEXUS/v3/epoch-chains` | ratchet 4B | actual |
| `NEXUS/v3/confirm/1`, `NEXUS/v3/confirm/2` | MAC confirm/ack | actual |
| `NEXUS/v3/legacy-root` | migración sesiones 4A | actual (migración) |
| `NEXUS/v2/relay-claim`, `NEXUS/v2/relay-fetch`, `NEXUS/v2/relay-delete` | firmas relé v2 | actual |
| `NEXUS/v1/vault`, `NEXUS/v1/vault-aad` | vault | actual |
| `NEXUS/backup-id`, `NEXUS/backup-tag`, `NEXUS/backup-aad`, `NEXUS/backup-aad/v2` | backup (prefijos crudos) | actual, ver aviso §11 |
| `NEXUS/v1/group` | firma estado de grupo | actual |
| `NEXUS/v2/mesh-tag`, `NEXUS/v2/mesh-blob` | malla v2 (prefijos crudos SHA-256) | actual, fuera de Lite |
| `nexus2:` / `NEXUS2:`, `nexus1:` / `NEXUS1:` | prefijos tarjeta texto/QR | actual / legacy |
| `NX` + `0x01` | cabecera paquete de sesión | actual |
| `NXB2` / `NXB1` | magic fragmento backup | actual / legacy |
| `NEXUS/v3/device` | certificado de dispositivo | **solo diseño D2, sin formato** |

---

## 15. Lo que NO es protocolo actual (diseños desktop/Lite)

- **Tarjeta v3** (`nexus3:`/`NEXUS3:`), certificado de dispositivo
  `Sign(primaria, "NEXUS/v3/device" ‖ accountId ‖ deviceId ‖
  hash(bundle) ‖ caducidad ‖ capacidades)` (esquema en prosa, sin encoding
  byte a byte), emparejamiento QR (solicitud con bundle/nombre/nonce,
  caducidad 10 min), caducidad de certificado 90 días, época de revocación,
  fan-out por dispositivo (máx. 5), recibos agregados, sincronización de
  eventos (Lamport + cadena de hashes, clave de sincronización rotada al
  revocar) y backfill: todo `[DISEÑO desktop]` D2–D5, **sin implementar**
  en Android según las fuentes. Lite L2 puede hablar el protocolo actual
  como identidad propia de banco de pruebas; L3+ depende de D2 en Android.
- **5D2/5D3** `[DISEÑO 5D]`: retirar `sessionId` constante de la cabecera y
  claims de relé no enlazables. No incluidos; el relé sigue viendo
  etiqueta↔identidad en el CLAIM y paquetes de una sesión enlazados por
  `sessionId`. La etiqueta inbox sigue derivándose de la identidad.
- Sin TLS en ningún transporte; destinos, horarios y tamaños por bucket
  visibles. Sin adjuntos/media en el protocolo actual descrito (texto
  ≤16 000 caracteres; ningún payload de adjunto consta en las fuentes).

---

## 16. Huecos: NO confirmado contra `main` real (bloqueantes y menores)

Bloqueantes para implementar esa parte en C sin vector/archivo de `main`:

1. **Todo el documento** está extraído de clon antiguo + finales de
   preparación; ninguna constante está verificada contra `main` real.
   Primera tarea L0: generar vectores desde `main` (ver
   `golden-vectors.md`) y corregir esta spec donde difieran.
2. **Backup NXB2**: discrepancia de longitud en AAD crear vs recuperar
   (§11). No implementar backup compatible sin vector de `main`.
3. **Vault de escritorio/Lite**: cabecera, sal, iteraciones y derivación
   exactas (§10.2). Bloquea L2 con vault compatible.
4. **`Messenger.kt` actual completo**: orden exacto de comprobaciones al
   recibir, enum `FrameResult`, cuotas y su contabilidad, qué tags se
   reclaman y caducidad de claims, cursor FETCH2 persistido, envoltura de
   sesión en Vault, rotación de preclaves/`deleteAfter`, `myCard()`
   exacta (vida = min(30 d, bundle)?), `initSeen` (qué hash, qué valor,
   cuándo expira), `cardState`/`cardGen`/`prekeyGen` encodings.
5. **Grupos fase 3**: payload GROUP_TEXT con hash de estado (orden de
   campos), fórmula de `stateHash()`, formato de grupo pendiente y si
   `GroupState` ganó campos.
6. **`Wire.split` por defecto** y límites exactos en cada llamante no
   final (tarjeta/grupo/sesión sí constan por diseño/final); `Wire.toLong/
   toInt` estrictos por diseño, sin final.
7. **`KalynaGcm` 5C**: firma exacta con `padBucketBytes` y call-sites de
   `Session.seal/sealPending` (sobre qué longitud se calcula el bucket).
8. **`Vault.kt` fase 2/3**: `batch`, `replaceAll`, `vaultGen` encoding,
   inventario de claves; `Models.kt` fase 2/3 (límites y `stateHash`).
9. **Malla v2**: layout de frames (fuera de Lite v1; solo si se porta).
10. **Versiones**: Bouncy Castle y JDK de `main`, y si `MLKEMPrivateKeyParameters.encoded`
    es exactamente la dk FIPS 203 de 3168 B sin envoltura ASN.1 en la
    versión usada. Sin esto, los vectores ML-KEM/Kalyna no son portables.
11. **UTF-8 inválido** y truncado de alias por caracteres vs bytes en
    parsers C (§2.1, §3.2); Base64url no canónico (§2.3).
12. **Tarjeta v3 / dispositivos / sincronización**: no existe formato;
    cualquier byte que Lite invente aquí divergirá de D2.

Menores / decisiones Lite pendientes: suelo de iteraciones KDF y aviso en
UI; tope de historial en disco; comportamiento sin relé y solo LAN
(interruptor IP local); si Lite acepta tarjetas v1 (recomendado: sí,
marcadas, nunca sustituyendo v2, igual que Android); si Lite implementa
backup NXB2 o solo restauración de identidad por frase cuando exista D2.

---

## 17. Checklist de rechazo para el parser C (resumen implementable)

- Longitudes: todo campo con tamaño exacto de su tabla; `Wire` sin campos
  de más ni de menos; prefijos que se salen del buffer ⇒ rechazo sin
  asignar memoria según la longitud declarada (buffers fijos/topados:
  frame mensajería 256 KiB, blob relé 8 MiB, paquete sesión según bucket
  máximo que se acepte, tarjeta ≲ 8 KiB por `maxFieldBytes` de fase 2).
- Firmas: bundle, tarjeta, iniciación, grupo y relé verificadas antes de
  confiar en cualquier campo; Ed25519 nulo rechazado (§1.2).
- DH X25519 todo cero o punto de orden pequeño ⇒ rechazo en iniciación,
  oferta y aceptación de ratchet. ML-KEM: ct/pk de tamaño exacto; la
  desencapsulación con ct manipulado da secreto pseudoaleatorio (FIPS 203)
  y el fallo llega por AEAD/firma, no por excepción: no filtrar oráculo.
- Frescura y anti-replay de §6, incluidos contadores y claves saltadas.
- AEAD: tag inválido, framing no múltiplo de 64, longitud interna
  imposible o relleno no cero ⇒ rechazo sin confirmar estado (sesión,
  ratchet y vault solo avanzan tras autenticar).
- Direcciones de tarjeta validadas y privadas solo con confirmación;
  alias/rutas de tarjeta v1 nunca de confianza.
- Relé: no aceptar GET v1 como lectura; FETCH v1 solo backup; FETCH2/
  DELETE2 solo con claim propio y nonce fresco; borrar solo seqs
  consumidos.
