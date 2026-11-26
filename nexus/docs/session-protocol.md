# Protocolo de sesión — Fase 2

## Handshake (1 mensaje)
1. El receptor publica un `PrekeyBundle`: clave de identidad Ed25519, clave pública ML-KEM-1024, clave pública X25519, firmado con su identidad.
2. El iniciador verifica el bundle, genera X25519 efímero, encapsula con ML-KEM-1024 y calcula `transcript = SHA-512(bundle ‖ identidad ‖ efímero ‖ ct ‖ fecha)`; lo firma con su identidad.
3. `HKDF-SHA512(ikm = ss_kem ‖ ss_x25519, salt = transcript, info = "NEXUS/v1/root")` produce dos cadenas de 64 bytes y un `sessionId` de 16.
4. El receptor verifica la firma, decapsula y deriva lo mismo (cadenas intercambiadas).

## Mensajes
- Clave de mensaje (64 B) = HKDF(cadena, "message-key"); siguiente cadena = HKDF(cadena, "next-chain"). Una clave por mensaje.
- Sobre: `header(51) ‖ nonce(64) ‖ Kalyna-512/512-GCM(texto ‖ tag)`.
- `header` = "NX", versión, sessionId, messageId aleatorio, contador (8), caducidad (8); va como AAD relleno a 64 bytes.
- Fallos de autenticación no cambian el estado. Se toleran hasta 64 mensajes desordenados; repeticiones se rechazan.
- Una sesión no puede enviar tras `mandatorySessionRekeyDays` (máx. 7): hay que repetir el handshake.

## Entrega (Fases 3-9)
- Trama: `1 ‖ Initiation ‖ sobre` (hasta que el otro lado responde) o `2 ‖ sobre`. TCP: 4 bytes de longitud + trama; el receptor devuelve 1 byte de acuse.
- Relé: `PUT(etiqueta16, ttl, blob)`, `GET(etiqueta16)` (consume) y `FETCH` (no consume, para fragmentos de copia). Etiquetas de sesión = HKDF(secreto de buzón, dirección ‖ día); iniciaciones van a la etiqueta de entrada derivada de la clave de identidad del receptor.
- Payload en sesión: `1` texto, `2` recibo (1 entregado, 2 leído), `3` texto de grupo, `4` estado de grupo firmado.

## Malla Bluetooth
- Descubrimiento: anuncio BLE con UUID de servicio NEXUS + PSM del canal L2CAP en la respuesta de escaneo. Canal L2CAP LE inseguro (sin emparejar) sobre el que corre `MeshNode.session`.
- Sesión simétrica: `HELLO` → `INVENTORY` (etiqueta16, id8, ttl4, saltos1) → `WANT` (ids) → `BLOBS` → `BYE`. Id = SHA-256(etiqueta ‖ blob)[:8]: incluye la etiqueta para que nadie pueda re-etiquetar un mensaje ajeno y bloquear el original.
- Un blob con etiqueta propia se entrega y se consume; un relé guarda el resto (saltos+1, ≤8, ≤24 h, cuotas); un no-relé solo comparte lo que él publicó.

- Límites por fase (HELLO 16 B, inventario 15 KB, WANT 2 KB, BLOBS 2 MB), máx. 64 mensajes ajenos guardados por encuentro y 32 por etiqueta.
