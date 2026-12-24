# Lite L2: CLI protocolo

## L2a (verificada, CI Lite #16 en los tres sistemas)

Transporte TCP con prefijo de longitud, cliente del rele v3 actual
(tras 5D3) i CLI `nexus-lite` con `inbox-tag`, `claim-pub`,
`relay-put` i `relay-poll`.

- Opcodes PUT=1, CLAIM=7, FETCH2=8, DELETE2=9, byte a byte como
  `RelayClient.kt`. Los v2 (4/5/6) ni se conocen.
- Claim/fetch/delete firmados con la clave efimera del buzon derivada
  de la seed de identidad i la etiqueta (5D3): el rele no ve kien
  reclama ni enlaza buzones entre si ni entre dias.
- Etiqueta de iniciacion rotativa por dia i etiqueta de sesion por
  dia, listas para sesiones.
- FETCH2 paginado sin destruir, DELETE2 solo de secuencias ya
  impresas, CSPRNG del sistema, sin hilos ni asignacion dinamica.

## L2b1: vault, identidad, tarjeta i contactos

Primera mitad de L2b, completa i verificable en un CI. Sesiones
sealed sender/ratchet i enviar/recibir texto son L2b2: no caben con
esto en una sola verificacion sin mezclar dos frentes gordos.

- Vault con el mismo formato k el desktop JVM (`DesktopEngine.kt` +
  `Vault.kt`): sidecar `vault.salt` con iteraciones i salt,
  master key PBKDF2-HMAC-SHA512 de 64 bytes, `nexus.vault` Kalyna-
  512-KGCM con el mapa Wire dentro i contador `vaultGen`. Las
  claves son las de `Messenger.kt` (`identity`, `settings`,
  `prekeys`, `cardState`, `contact/<id>`, `cardGen/<id>`), asi k la
  carpeta se abre en el PC actual i al reves. Contraseña en ASCII
  para k PBEKeySpec i Lite deriven lo mismo.
- KDF calibrado al crear: se mide la maquina i se busca tardar unos
  2,5 s, con suelo 100.000 iteraciones (el minimo k el desktop JVM
  acepta) i techo 600.000 (lo k usa el desktop). En un Pentium III
  el suelo manda i desbloquear tardara mas: compromiso dicho, no
  escondido; la CLI exige contraseña de 12 o mas al crear.
- Identidad Ed25519 con id de 16 bytes, prekeys v2 firmadas
  (ML-KEM-1024 + X25519, caducidad 14 dias, rotacion a los 7 dias,
  maximo 3 juegos guardados como en Android) i tarjeta v2 firmada
  entera `nexus2:`/`NEXUS2:` con generacion anti-rollback i
  caducidad de 30 dias o la del bundle, lo k llegue antes.
- `add-contact` verifica firmas, caducidades, generacion (una v1
  nunca sustituye a una v2, una generacion vieja es rollback) i
  direcciones privadas solo con `--allow-private`. Tarjetas v1 se
  leen para migrar; la v3 de dispositivos se rechaza asta el
  vinculado Lite (L3), i un contacto v3 ya guardado no se toca.
- CLI: `init`, `card [--qr]`, `whoami`, `add-contact`, `contacts`,
  mas los comandos de rele de L2a. Contraseña sin eco o por
  `NEXUS_LITE_PASSWORD` para CI, nunca por argv.
- Techos: sin hilos ni malloc, vault fijo de 128 entradas / valor
  32 KiB / plano 256 KiB (un historial gordo del desktop JVM puede
  pasar de eso: Lite no lo abre asta k L2b2/L5 paginen historial),
  binario CLI <=1,5 MB i RSS <=16 MB en CI, i686 pentium3 sin SSE2.

Honesto: todabia no ay sesiones ni texto, asi k `relay-put`/
`relay-poll` siguen con seed-file i blobs opacos. L2b2: iniciacion
sellada 5D1, etiqueta de ruta 5D2, ratchet de epocas 4B,
enviar/recibir por rele v3 (i TCP si cabe) con vectores contra
Kotlin; la interop real Lite-Android se prueba despues. Luego L3
vinculado, L4 GUI FLTK, L5 fan-out/sincronizacion.

## L2b2: sesiones sealed sender, ratchet i texto por rele

La segunda mitad de L2b. Lo de arriba era el estado al cerrar
L2b1; esto es lo k entra ahora, i lo k no entra tambien se dice.

- Sesiones de verdad sobre el rele v3: iniciacion sellada 5D1 (el
  primer paquete no dice kien lo manda, ba sellado contra la
  prekey del contacto), etiqueta de ruta rotativa 5D2 (sin
  sessionId constante k el rele pueda seguir) i ratchet de epocas
  4B hibrido DH/KEM como el de Messenger. El claim efimero por
  buzon sigue siendo el 5D3 de L2a.
- CLI: `send <dir> <alias> <texto>` i `poll <dir>`, sobre el vault
  de L2b1. Texto maximo 4000 bytes, bytes de verdad, no caracteres:
  un texto con acentos o emojis ocupa mas de lo k parece i si se
  pasa se rechaza, no se recorta a escondidas.
- Recibos: cuando el otro ace poll i coje el mensaje, buelbe un
  recibo por la sesion i el k mando lo be en su siguiente poll.
- Kalyna con bucket: al cifrar se rellena asta un tamaño fijo
  (`nl_kalyna512_kgcm_encrypt_bucket`) pa k el tamaño del paquete
  no chibe el del texto, i al descifrar se acepta cualkier framed
  multiplo de 64 con el reyeno a ceros, k es lo k ace Kotlin. Antes
  el C exigia el framed justo i abria rechazado los paquetes de
  Android con bucket 512, eso ya esta corregido.
- Compatibilidad, dicha clara: las sesiones i los paquetes son los
  de Messenger, byte a byte, pero el outbox (la cola de salida
  local) es propio de Lite i no es el de Messenger. O sea, ablar
  con el protocolo si, compartir la cola de pendientes con Android
  o el desktop JVM no: cada uno guarda la suya.
- Lo k no ay todabia: ni TCP directo entre pares, ni grupos, ni
  dispositivos vinculados. Eso es L3 en adelante, no esta fase, i
  aki todo ba por rele o no ba.
- Verificacion de esta fase: `test_session` en los tres sistemas i,
  en Ubuntu, el interop contra el rele mock independiente con dos
  instancias Lite (alice i bob) mandandose texto i recibo en los
  dos sentidos, ademas de la fase seed-file de L2a. Techos los de
  siempre: binario CLI <=1,5 MB, RSS <=16 MB e i686 pentium3 sin
  SSE2, k `session.c` entra por el glob de `src/` como los demas.
- Honesto: la interop real contra Android (un movil de verdad
  mandando i recibiendo con Lite) no se prueba en esta fase, ba en
  una fase aparte. K los formatos sean los de Messenger i k dos
  Lite se entiendan por el rele no es lo mismo k aberlo probado
  contra el movil, i no se vende como si lo fuera.

## L3: vinculado Lite como WhatsApp

La CLI Lite ya puede ser un dispositivo vinculado de la cuenta del
móvil, y también hacer de primario para vincular otro Lite (útil
para probar y para un PC viejo como principal, aunque el primario
de verdad sigue siendo el móvil):

- `link-request <dir> [nombre] [--qr]` enseña la solicitud
  `nexuslink1:`/`NEXUSLINK1:` firmada por este aparato, válida 10
  minutos; el nonce pendiente se guarda en el vault
  (`pairingNonce`, como Messenger). `link-accept <dir> <archivo>`
  abre la respuesta sellada `nexuslink2:` con las preclaves propias,
  comprueba que el certificado es para esta clave, que encadena a
  la cuenta de la tarjeta v3 y que la tarjeta incluye este aparato,
  y guarda `linked` = Wire(certificado, tarjeta v3) en el vault.
  La clave privada principal nunca sale del móvil.
- `approve-pairing <dir> <solicitud> [respuesta]` en el primario:
  registra el aparato en `devices` (Wire con época de revocación y
  lista, como Messenger), firma su certificado de 90 días, le manda
  la foto inicial por SYNC y enseña/garda la respuesta sellada.
  `devices <dir>` lista la cuenta y sus aparatos. `card --account`
  enseña la tarjeta v3 `nexus3:`/`NEXUS3:` (el vinculado enseña la
  del primario, no firma tarjetas de cuenta).
- `add-contact` acepta tarjetas v3 con anti-rollback de generación
  y de época de revocación, direcciones privadas solo con
  `--allow-private`, y guarda el contacto en el formato de
  `Contact.toBytes` (5 campos con la v3 al final). Un contacto v3
  ya guardado se carga y se usa, ya no se salta.
- Envío con fan-out por dispositivo (máximo 5, sesión por par de
  aparatos, TEXT2 con id común), copia propia SELF_COPY a mis otros
  aparatos con la tarjeta del contacto, y el vinculado envía como
  la cuenta: el receptor resuelve su clave solo si está en la
  tarjeta v3 con certificado vivo de la época vigente. El 1:1
  contra una tarjeta v2 sin aparatos propios no cambia de formato.
- SYNC entre aparatos propios: foto inicial al vincular (alias y
  contactos; Lite no guarda historial de chat, así que no hay
  mensajes que mandar en la foto y el historial que llega se
  enseña al llegar y se deduplica por id, no se guarda), contacto
  añadido/borrado, alias, estado, historial, petición de foto si
  el vinculado nunca la recibió (`sync-request` y automático en
  `poll` con freno de una hora), tarjeta de cuenta nueva y fin de
  foto. Solo se acepta SYNC de un aparato de mi cuenta con
  certificado vivo, y el evento tiene que venir del aparato de la
  sesión.
- Revocación: `revoke-device <dir> <nombre|clave-hex>` en el
  primario sube la época, reemite los certificados de los que
  quedan, avisa al revocado con la tarjeta nueva (un cliente
  honesto se desvincula solo al recibirla), reparte la tarjeta v3
  a mis aparatos y a los contactos, y al aplicarla los contactos
  purgan sesiones y cola hacia el revocado. Revocar corta el
  futuro, no borra lo ya sincronizado. `renew-certificates
  [--force]` renueva los que caducan en 30 días o menos (también
  automático en `poll` del primario y al pedir foto); el vinculado
  adopta su certificado nuevo por SYNC.
- Techos de siempre: sin hilos ni malloc, sesiones máximo 24 y
  outbox máximo 16 items en la CLI, y el fan-out entero tiene que
  caber en el valor de 32 KiB del vault o se rechaza con error
  claro antes de sellar nada. CI verifica test_devices, el interop
  de vinculado contra el relé mock, binario CLI <=1,5 MB, RSS
  <=16 MB e i686 pentium3 sin SSE2 sobre todo `src/`.

Honesto: sin grupos en Lite todavía (los payloads de grupo se
rechazan y el SYNC de grupo se salta), sin TCP directo, sin
historial guardado (la foto no lleva mensajes y lo que llega por
SYNC se enseña, no se persiste como conversación), y la
interoperabilidad real contra Android sigue en su fase aparte:
los formatos son los de Messenger byte a byte y el interop de CI
vincula dos Lite de verdad por el relé mock, que no es lo mismo
que haberlo probado contra el móvil.
