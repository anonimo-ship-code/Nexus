# NEXUS

Mensajería P2P para Android: libre, sin publicidad, sin telemetría y sin teléfono ni correo. Cifrado de contenido con Kalyna-512/512-GCM, sesiones híbridas ML-KEM-1024 + X25519 firmadas con Ed25519.

> **Estado de seguridad:** Nexus sigue siendo experimental. No lo uses para proteger información crítica hasta cerrar las fases de corrección de seguridad y la validación criptográfica externa.

## Compilar y probar

Android Studio (o JDK 17+ y Android SDK 35):

```
./gradlew testDebugUnitTest   # 113 tests JVM: cripto, sesiones, relé, malla, grupos, copias
./gradlew assembleDebug       # app/build/outputs/apk/debug/app-debug.apk
```

El APK debug es solo para pruebas. Para distribuir Nexus hay que compilar `assembleRelease` con una clave de firma propia guardada fuera del repositorio; GitHub Actions usa los secretos `NEXUS_KEYSTORE_BASE64`, `NEXUS_KEYSTORE_PASSWORD`, `NEXUS_KEY_ALIAS` y `NEXUS_KEY_PASSWORD` cuando están configurados.

Si Gradle no encuentra el SDK, crea `local.properties` con `sdk.dir=<ruta>` (Android Studio lo hace solo).

## Probarlo en 5 minutos (dos móviles en la misma wifi)

1. Instala el APK en los dos y ábrelo.
2. En uno: **Mi tarjeta → Mostrar QR**. En el otro: **Añadir → Escanear QR**. Después al revés (los dos deben añadirse).
   Sin cámara: **Mi tarjeta → Compartir/Copiar** y en el otro **Añadir** y pegar el texto.
4. Compara la huella (en el chat: *Huella / verificar*) y marca como verificado.
5. Escribe. Verás ⏳ en cola, ✓ entregado al otro lado, ✓✓ recibido y ✓✓ leído.

Sin wifi común: usa un relé (abajo) y ponlo en **Ajustes → Relés** en los dos móviles.

## Red Bluetooth (malla sin Internet)

Al abrir la app por primera vez te pregunta si quieres formar parte de la red. Si dices **sí**, todo se configura solo: permisos de Bluetooth, activar Bluetooth, servicio en segundo plano y papel de **relé**. No hay que introducir direcciones ni ajustes.

- Los móviles con NEXUS cercanos se descubren por Bluetooth LE y abren un canal L2CAP (Android 10+), sin emparejar.
- Los mensajes salen cifrados de extremo a extremo y etiquetados con las mismas etiquetas rotatorias que los relés de Internet; el móvil que los transporta no sabe quién habla con quién ni puede leerlos.
- Un **relé** guarda y reenvía mensajes de otros (máx. 16 MB, 512 mensajes, 24 h de vida, 8 saltos). **Solo mis mensajes** usa la malla para lo tuyo pero no transporta nada ajeno. Se cambia en Ajustes.
- Sale por TCP/relé de Internet si puede y, además, se deja en la malla; el primero que lo entregue gana.
- Los mensajes ajenos que llevas se guardan solo en memoria: si cierras la app, se pierden (el remitente los vuelve a publicar).

## Relé (store-and-forward)

Un relé solo ve etiquetas rotatorias y datos cifrados. Dos formas de tenerlo:

- En el PC/servidor: `java -jar tools/nexus-relay.jar 9000 ./datos` (puerto y carpeta opcional para persistir).
- En un móvil: **Ajustes → Ser relé para otros** (puerto 9000).

Escríbelo como `host:puerto` en Ajustes. Vuelve a compartir tu tarjeta después de cambiarlo.

## Qué hay (paquetes `org.nexus.p2p`)

| Paquete | Contenido |
|---|---|
| `security` | Kalyna-512/512-GCM, ML-KEM-1024, HKDF-SHA512, identidad Ed25519, huellas |
| `session` | Handshake híbrido, ratchet simétrico, sobres autenticados, buzones rotatorios |
| `messaging` | `Messenger`: contactos, cola offline, recibos, grupos por épocas, copias |
| `transport` | TCP directo con confirmación y cliente de relé |
| `mesh` | `MeshNode`: malla store-and-forward (inventario, petición, reenvío con límite de saltos y cuotas) |
| `relay` | Servidor de relé con TTL y cuotas |
| `storage` | `Vault` cifrado en un solo archivo; clave maestra envuelta por Android Keystore |
| `recovery` | Reed-Solomon k-de-n sobre GF(256) y copias cifradas con scrypt |
| `app` | Pantallas: contactos, chat, ajustes |
| raíz | `NexusService` (segundo plano + notificaciones), `BootReceiver`, `NexusApplication` |

Protocolo: [docs/session-protocol.md](docs/session-protocol.md). Fase 1: [arquitectura](docs/architecture.md), [amenazas](docs/threat-model.md), [decisión cripto](docs/crypto-decision-record.md).

## Cómo funciona lo importante

- **Entrega:** primero TCP directo a las direcciones de la tarjeta (LAN o IP pública con puerto abierto), después relés. Los mensajes caducan a los 7 días.
- **Grupos:** el admin firma cada época (miembros + tarjetas). Cada mensaje se cifra por separado hacia cada miembro, así quien sale deja de recibir al instante.
- **Copia de seguridad:** identidad, contactos, grupos e historial → cifrado con frase + contraseña → 5 fragmentos repartidos entre tus relés; bastan 3. Las sesiones no se copian: se renegocian solas.

## Límites conocidos

- **Wi-Fi Direct no está.** Bluetooth LE necesita Android 10 o superior; en versiones anteriores solo hay TCP y relés.
- La malla Bluetooth está probada aquí con sockets entre «móviles» simulados, pero **no con radios reales**: el primer ensayo real con 2-3 móviles puede destapar ajustes de BLE por fabricante.
- Un atacante cercano puede llenar el almacén de un relé con basura (máx. 16 MB, 32 mensajes por buzón, 64 por encuentro); el contenido no se puede leer ni falsificar, pero sí ocupar espacio hasta que caduque (24 h).
- Quien esté cerca puede ver que usas NEXUS (anuncio BLE con un UUID fijo); la dirección Bluetooth rota sola.
- **Segundo plano:** un servicio en primer plano mantiene la escucha y consulta relés (notificación fija obligatoria de Android) y avisa de mensajes nuevos con el contenido oculto en pantalla bloqueada. Se arranca solo tras reiniciar el móvil. Se desactiva en Ajustes. En móviles con ahorro de batería agresivo (Xiaomi, Huawei…) pon la app en *sin restricciones* (botón en Ajustes) o el sistema la matará.
- El QR es muy denso (versión ~35) porque la tarjeta lleva la clave ML-KEM-1024: sube el brillo y acércalo. Si no escanea, usa el texto.
- El QR usa la librería `zxing-android-embedded` (Gradle la descarga en la primera sincronización).
- Los metadatos de red (IP, hora) son visibles para peers y relés; el contenido y las identidades no.
- Los prekeys rotan cada 7 días y se conservan 3 generaciones; no hay ratchet con DH nuevo por mensaje.
- El anti-replay de iniciaciones no se persiste entre reinicios y el Vault no detecta que lo sustituyan por una copia antigua.
- Faltan vectores de prueba oficiales DSTU 7624 y una auditoría externa: **no uses esto para proteger nada crítico todavía**.

## Si algo falla

- **«Red no disponible … EPERM»:** Android bloquea la red a la app. En el móvil: Ajustes → Apps → NEXUS → permisos / uso de datos, y permite Wi-Fi y datos móviles (en Xiaomi/HyperOS también «Restringir uso de datos» y «Ahorro de batería: sin restricciones»).
- **La app se cierra:** al volver a abrirla muestra el error con un botón *Copiar*; pégalo tal cual.
