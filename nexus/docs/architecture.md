# Arquitectura de NEXUS — Fase 1

## Principios y límites

NEXUS no tiene servidor central obligatorio. Eso no equivale a disponibilidad garantizada: para recibir a distancia hace falta una ruta P2P o un relé voluntario; para recuperar datos distribuidos debe sobrevivir un número mínimo de fragmentos. La aplicación mostrará estos límites, sin prometer recuperación u operación offline absolutas.

Los transportes se eligen por disponibilidad: Bluetooth/BLE, Wi-Fi Direct, LAN/Wi-Fi y P2P por Internet. La capa de mensajería no conoce el transporte: recibe enlaces autenticados que mueven sobres cifrados. Cualquier descubrimiento es opcional y sustituible; no conserva mensajes ni claves privadas.

## Módulos Android

| Módulo | Responsabilidad | No puede hacer |
|---|---|---|
| `app-ui` | Pantallas, notificaciones, controles de privacidad | Cifrar o manejar claves directamente |
| `domain` | Casos de uso y políticas | Acceder a sockets o base de datos |
| `identity` | Identidad local, QR, huellas | Enviar secretos a la red |
| `crypto` | Primitivas, sesiones, ratchet y sobres | Mostrar o registrar secretos |
| `transport` | BLE, Wi-Fi Direct, LAN e Internet | Interpretar texto o claves |
| `protocol` | Sesiones, acuses, anti-replay, expiración | Elegir permisos Android |
| `storage-local` | Estado cifrado y cola saliente | Publicar datos sin cifrar |
| `relay` | Transporte opaco con TTL | Descifrar o retener indefinidamente |
| `distributed-store` | Fragmentos cifrados y redundancia | Poseer claves de respaldo |

Las dependencias fluyen hacia dentro: UI, transporte y almacenamiento llaman al dominio y protocolo; sólo `crypto` manipula material de claves.

## Identidad y sesiones

Cada instalación crea un identificador aleatorio y una identidad de firma local. El nombre de usuario es un alias editable. El QR/código de contacto incluye el identificador, claves públicas, versión de protocolo y huella verificable fuera de banda.

La primera sesión usa establecimiento híbrido: ML-KEM-1024 más secreto clásico efímero. La identidad firma el establecimiento. Una ratchet de sesión genera claves de mensaje; se rota por mensaje y se fuerza un nuevo establecimiento como máximo cada siete días, además de tras revocación, cambio de identidad o petición manual. Un cambio de identidad bloquea los envíos automáticos hasta aceptarlo o verificarlo.

## Sobres y relés

Antes de salir del dispositivo, un mensaje recibe ID aleatorio, contador de sesión y caducidad; contenido y adjuntos se cifran con una clave desechable; los encabezados mínimos se autentican como datos asociados. Los acuses de enviado, recibido y leído son sobres E2E independientes. “Enviado” sólo confirma una cola/ruta local, no recepción.

Un relé recibe el sobre opaco, una etiqueta de buzón rotatoria y TTL. Aplica límites de tamaño, cuota y antiabuso; no recibe las claves de contenido. Puede retrasar, borrar o correlacionar tráfico, por lo que no es una garantía de entrega.

## Datos distribuidos y recuperación

| Clase | Ubicación | Protección | Vida |
|---|---|---|---|
| Estado local | Dispositivo propio | Base cifrada y Keystore | Mientras exista el dispositivo |
| Cola de relé | Nodos voluntarios | Sobre E2E opaco | TTL corto |
| Respaldo distribuido | Nodos voluntarios | Cifrado antes de fragmentar | Hasta renovación/revocación |
| Metadatos de ruta | Transporte | Etiquetas rotatorias, TTL | Mínima |

Un respaldo se cifra y autentica localmente, se divide con codificación de borrado `k-de-n` y cada fragmento se cifra/etiqueta de nuevo para su nodo. Ningún nodo posee la base completa ni la clave de respaldo. Frase y contraseña desbloquean un *recovery capsule* cifrado con la referencia al manifiesto y secretos de recuperación; no contienen el historial en claro.

La recuperación exige al menos `k` fragmentos válidos y accesibles. `k/n`, renovación y capacidad cedida son parámetros de producto que se validarán contra disponibilidad real.

## Grupos

La membresía es estado firmado y versionado, replicado entre miembros. Todo cambio de miembros crea una época nueva y nuevas claves de grupo. Un expulsado no puede abrir épocas futuras; no se puede borrar lo que ya hubiera recibido.

## Puerta de Fase 2

No se implementará criptografía propia. Cada biblioteca debe tener licencia compatible, mantenimiento verificable, vectores DSTU/ML-KEM, pruebas negativas, revisión JNI/Kotlin e interoperabilidad. Si no existe una implementación Android apta de Kalyna-512/512-GCM, el proyecto se detiene en esa decisión: no se sustituye silenciosamente.

