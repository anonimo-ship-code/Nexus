# Cadena de suministro (fase 6)

Qué garantiza CI desde la fase 6 y qué no. Nexus sigue experimental.

## Fijado en 6A

- **Actions por SHA completo** con comentario de versión (antes etiquetas
  móviles `@v4`): checkout v5.1.0, setup-java v5.7.0, setup-android
  v4.0.4 y upload-artifact v6.0.0. Un tag re-apuntado ya no cambia el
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

## Hecho en 6B

- **Relé desde fuente**: módulo JVM `:relay` que compila en su sitio las
  mismas fuentes de la app (`relay/`, `transport/Transport.kt`,
  `security/Wire.kt`, `security/Identity.kt`; `FrameResult` se movió de
  `messaging` a `transport` para no arrastrar Models). La tarea
  `relayJar` hace el fat-jar ejecutable
  (`Main-Class: org.nexus.p2p.relay.RelayMainKt`, sin las firmas de
  Bouncy Castle, orden y fechas fijos para hash reproducible). CI lo
  compila, lo arranca como smoke test y lo mete en el artefacto y en
  `SHA256SUMS.txt` en vez del binario de `tools/`. El JAR opaco de
  `nexus/tools/` se retira del repo cuando el artefacto compilado esté
  verificado en una ejecución en verde; hasta entonces no se usa.
- **Manifiesto fusionado**: `nexus/tools/check_merged_manifest.py` corre
  en CI sobre el manifiesto fusionado (release, o debug si no hay firma)
  con la misma lista permitida de permisos y exportados que el
  ManifestTest, más el permiso propio
  `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` de AndroidX. Un permiso o
  un exportado que cuele una librería rompe CI.
- **SBOM**: plugin CycloneDX 3.6.1 fijado en el build raíz; CI genera
  `Nexus-app-SBOM.cdx.json` y `Nexus-relay-SBOM.cdx.json` desde el grafo
  resuelto, los adjunta al artefacto y los cubre con `SHA256SUMS.txt`.
- **Escaneo OSV**: workflow `osv.yml` separado, sin secretos de firma,
  semanal y manual, con la action oficial de Google fijada por SHA
  (v2.8.1) y resultados en Security > Code scanning. No bloquea la
  compilación del APK. Ojo: OSV-Scanner lee lockfiles; hasta que se
  commiteen los `gradle.lockfile` puede no encontrar paquetes Gradle.
- **Verificación de dependencias, preparada**: workflow manual
  `generar-verificacion.yml` que genera con Gradle
  `verification-metadata.xml` (sha256) y los `gradle.lockfile` y los deja
  como artefacto, sin commitear nada. `build.yml` ya usa
  `--dependency-verification strict` automáticamente en cuanto el
  metadata exista en el repo; sin él avisa y sigue.

## Residuos honestos tras 6B

1. **Verification metadata sin commitear todavía**: hay que lanzar
   `generar-verificacion.yml`, revisar cada hash contra el repositorio
   oficial y commitear el XML y los lockfiles; solo entonces la
   verificación estricta y el escaneo OSV de Gradle son reales. Activar
   dependency locking en los scripts va en ese mismo paso, con los
   lockfiles ya presentes. No se ha fabricado ningún hash a mano.
2. Atestación de procedencia en job aparte (`atestacion` en
   `build.yml`): descarga el artefacto ya compilado y lo atesta con
   `actions/attest` fijada por SHA. Solo ese job tiene
   `id-token`/`attestations` de escritura y no ve los secretos de
   firma; el job que firma sigue con `contents: read`. Se verifica con
   `gh attestation verify <archivo> --repo anonimo-ship-code/Nexus`.
3. `nexus/tools/nexus-relay.jar` se retira del repo en el cierre 6B:
   el artefacto compilado desde fuente ya está verificado en verde
   (CI #278 y siguientes) y CI no lo publica desde 6B.
4. Kalyna-512/512-GCM sigue sin vectores oficiales DSTU en CI ni
   contraste con segunda implementación (el estándar es de pago y los
   vectores de webs de terceros no se incorporan sin verificar contra
   el texto oficial). Si no se puede validar el perfil, migrar a un
   AEAD estándar auditado.
5. Las alertas de Dependabot se activan a mano en los ajustes del repo
   (Settings > Code security); ningún workflow puede hacerlo.
