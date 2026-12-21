# Cadena de suministro (fase 6)

Qué garantiza CI desde la fase 6 y qué no. Nexus sigue experimental.

## Fijado en 6A

- **Actions por SHA completo** con comentario de versión (antes etiquetas
  móviles `@v4`): checkout v4.4.0, setup-java v4.7.1, setup-android
  v4.0.4 y upload-artifact v4.6.2. Un tag re-apuntado ya no cambia el
  código que corre con los secretos de firma. Dependabot propone las
  subidas por PR; nada se fusiona solo.
- **Runner fijo** `ubuntu-24.04` en vez de `ubuntu-latest`, permisos
  `contents: read`, `persist-credentials: false` y timeout de 20 min
  (ya existían desde la fase 0).
- **JDK Temurin 17** declarado; el parche exacto de Temurin lo resuelve
  setup-java y puede variar entre ejecuciones (residuo aceptado: fijar
  parche exacto arriesga que desaparezca del catálogo).
- **Checksum de la distribución Gradle 8.9** en
  `gradle-wrapper.properties` (`distributionSha256Sum`): el wrapper
  verifica el zip descargado antes de ejecutarlo.
- **Artefacto trazable**: nombre `Nexus-APK-<commit>`, retención 14 días,
  `BUILD-INFO.txt` con commit y ref, y `SHA256SUMS.txt` cubriendo el APK
  y también `nexus-relay.jar` tal como está en el repo en ese commit.
- **Test de manifiesto** con lista exacta permitida de permisos y de
  componentes exportados: un permiso nuevo o un componente exportado de
  más rompe CI hasta revisarlo y añadirlo a la lista a propósito. Ojo:
  es el manifiesto fuente, no el fusionado; una librería podría añadir
  permisos al fusionar sin que este test lo vea (ver 6B).

## Residuos honestos tras 6A

1. Sin `verification-metadata.xml` ni lockfiles: las dependencias
   Gradle se resuelven por versión desde google()/mavenCentral() sin
   verificar hash. Una dependencia comprometida en el repositorio
   entraría sin cambiar ningún hash revisado.
2. Sin SBOM ni atestación de procedencia: el artefacto se liga al commit
   por nombre y SHA256SUMS, pero no hay firma de procedencia (exige
   permisos `id-token`/`attestations` de escritura que no se han querido
   conceder al workflow que maneja la clave de firma).
3. `nexus/tools/nexus-relay.jar` sigue siendo un binario opaco en el
   repo: CI publica su hash por commit, pero no lo reconstruye desde
   fuente, así que no se ha demostrado que corresponda al código.
4. Kalyna-512/512-GCM sigue sin vectores oficiales DSTU en CI ni
   contraste con segunda implementación (ver crypto-decision-record).
5. Las actions fijadas son de la línea v4 (runtime Node 20 con avisos de
   deprecación). Subir de major es un cambio aparte, vía Dependabot.

## Diseño 6B (siguiente paso, no incluido)

- **Verification metadata**: generar en una máquina con Gradle
  `./gradlew --write-verification-metadata sha256` (y revisar cada hash
  contra el repositorio oficial antes de commitear), activar dependency
  locking y `--dependency-verification strict` en CI. No fabricar el
  XML a mano.
- **Relé desde fuente**: extraer un módulo JVM `:relay` en
  `settings.gradle.kts` con plugin `org.jetbrains.kotlin.jvm` (misma
  versión que el Android), fuentes `relay/`, `transport/Transport.kt`,
  `security/Wire.kt` e `Identity.kt`, dependencia Bouncy Castle 1.86, y
  tarea fat-jar con `Main-Class: org.nexus.p2p.relay.RelayMain`
  excluyendo firmas `META-INF/*.SF|*.DSA|*.RSA`. Antes hay que mover
  `FrameResult` de `messaging` a `transport` (o a un archivo propio sin
  dependencias) para que el módulo no arrastre Models/Handshake. CI
  compila el JAR, lo incluye en el artefacto y en SHA256SUMS; solo
  entonces se retira el binario del repo y el README pasa a enlazar el
  artefacto. No se hizo en 6A porque sin poder compilar localmente el
  fat-jar (clases, stdlib, BC firmado) era el cambio con más riesgo de
  romper CI de toda la fase.
- **Manifiesto fusionado**: test o paso CI sobre
  `app/build/intermediates/merged_manifests/release/AndroidManifest.xml`
  con la misma lista permitida, para cazar permisos de librerías
  (ZXing/AndroidX) tras cada actualización.
- **SBOM**: plugin CycloneDX de Gradle con versión fijada y verificada,
  generado en CI y adjunto al artefacto.
- **Kalyna/DSTU**: vectores oficiales DSTU 7624:2014 para
  Kalyna-512/512-GCM desde la fuente primaria (el estándar es de pago;
  los vectores que circulan por webs de terceros no se han incorporado
  sin verificar contra el texto oficial), contraste con una segunda
  implementación independiente y límites por clave/nonce documentados.
  Si no se puede validar el perfil, migrar a un AEAD estándar auditado.
- **Escaneo**: Dependabot alerts activado en ajustes del repo y, si se
  quiere OSV/Dependency Review en CI, action oficial fijada por SHA en
  un workflow separado sin secretos de firma.
