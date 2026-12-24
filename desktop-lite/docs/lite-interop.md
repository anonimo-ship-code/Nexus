# Interoperabilidad real Lite ↔ núcleo Kotlin

Hasta L4, Lite se probaba contra un relé mock en Python y contra
vectores: eso demuestra que Lite habla con lo que creemos que es el
protocolo, no con la otra implementación. Esta fase añade el cruce
de verdad, como pide el diseño Lite («Interop real en CI» es el
criterio de aceptación, no los vectores solos).

## Qué corre en CI

Workflow `.github/workflows/interop.yml`, solo Ubuntu (es un test de
protocolo, no de sistema operativo, y así no depende de la cola de
runners de macOS). Se dispara cuando cambia `desktop-lite/**`, el
núcleo Kotlin (`nexus/app/src/main/java/org/nexus/p2p/**`,
`nexus/core/**`, `nexus/desktop-cli/**`, `nexus/relay/**`) o el
propio workflow.

Tres piezas reales del repo, por socket, sin emulador:

1. **Relé JVM real** (`:relay:relayJar`, el mismo `RelayServer.kt`
   de producción) en un puerto libre de 127.0.0.1.
2. **Núcleo Kotlin real** vía la CLI de escritorio (`:desktop-cli`
   sobre `:core`, que compila las mismas fuentes de `nexus/app` que
   la app de Android). Hace de móvil/primario.
3. **CLI Lite en C** (`nexus-lite`, compilada sin GUI FLTK: el test
   no necesita ventana y el techo Lite no se toca).

El orquestador es `desktop-lite/tools/interop_android.py`.

## Qué se comprueba

- Tarjetas v2 cruzadas: cada lado importa la del otro.
- Texto Lite → Kotlin con sesión sealed sender nueva, y recibo de
  vuelta en Lite.
- Texto Kotlin → Lite por la misma sesión, y el historial Kotlin
  marca el mensaje entregado (recibo E2E de Lite).
- Un segundo Lite se vincula como dispositivo de la cuenta Kotlin:
  el primario Kotlin aprueba su solicitud (comando nuevo
  `approve-pairing` en la CLI de escritorio), el vinculado recibe
  la foto inicial de contactos por SYNC sin añadir nada a mano.
- El contacto Lite importa la tarjeta v3 de la cuenta Kotlin.
- El vinculado manda como la cuenta: lo recibe el contacto y el
  primario ve la copia propia.
- El contacto manda a la cuenta: fan-out al primario Kotlin y al
  vinculado Lite.
- Revocación desde el primario Kotlin (comando nuevo
  `revoke-device`): el vinculado recibe el aviso y se desvincula
  solo.

## Qué no prueba (prueba manual con el móvil)

- La UI de Android, el Keystore, notificaciones, Doze ni el escaneo
  QR con la cámara: en CI no hay móvil. Vincular el Lite escaneando
  el QR con el teléfono real y chatear con la app instalada sigue
  siendo prueba manual.
- Bluetooth mesh, grupos y adjuntos: Lite no los tiene (grupos) o
  quedan fuera de esta fase.
- Hardware Pentium III real: eso es el escaneo i686/SSE2 del
  workflow Lite y, cuando se pueda, 86Box/hardware (L6).

## Comandos nuevos en la CLI Kotlin

`approve-pairing --file solicitud.txt [--out respuesta.txt]` y
`revoke-device <nombre|clave-hex>`: el primario de escritorio no
podía aprobar ni revocar, solo el móvil. La confirmación es teclear
el comando viendo nombre y huella, como en el móvil se confirma en
pantalla. Ambos dejan el worker unos segundos depositando en el
relé la foto inicial / la tarjeta nueva antes de cerrar, para que
no se queden en cola hasta el próximo arranque.
