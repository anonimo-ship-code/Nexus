# Límites anti-DoS (fase 2)

Sin cambio de protocolo: los clientes y relés anteriores siguen hablando con
los nuevos; lo que cambia es cuánto trabajo acepta cada uno antes de cortar.

| Límite | Valor |
|---|---|
| Frame de mensajería (TCP directo y `handleFrame`) | 256 KiB |
| Texto recibido (1:1 y grupo) | 16.000 caracteres, igual que al enviar |
| Sesiones por contacto / globales | 8 / 256 |
| Iniciaciones nuevas por contacto / globales | 30 / 120 por hora |
| Contactos / grupos | 1.024 / 128 |
| Miembros por grupo (sin duplicados) | 64 |
| Historial por conversación | 500 mensajes y 8 MiB de texto |
| Outbox | 1.024 items y 16 MiB (solo bloquea envíos nuevos del usuario) |
| Conexiones TCP simultáneas / por IP | 32 / 4, 256 frames y 60 s por conexión |
| Conexiones al relé / por IP | 64 / 8, 512 frames y 60 s por conexión |
| Peticiones al relé por IP | 600/min (PUT 300/min) |
| Etiquetas (buzones) en el relé | 4.096; claims 8.192; nonces 16.384 |
| Respuesta de relé aceptada por el cliente | FETCH2 4 MiB+64 KiB; resto 9 MiB |

Además: la sesión entrante no se persiste hasta que el primer paquete
autentica; en grupos se comprueba primero que el remitente es el admin y su
firma, y solo después se verifican las tarjetas de miembros; parsing estricto
de longitudes de claves/firmas/IDs y de `Session.restore()`; y las escrituras
del Vault se agrupan por operación (`Vault.batch`) en vez de recifrar todo el
archivo por cada guardado parcial.

Residuos (posible 2B): ID de generación de preclave en la iniciación (toca el
formato del handshake; se haría versionado), Vault incremental de verdad,
streaming de frames grandes del relé/backup y rate limiting por identidad
reclamada en el listener TCP (hoy es por IP y por contacto ya autenticado).
