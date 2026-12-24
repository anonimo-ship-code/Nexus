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
