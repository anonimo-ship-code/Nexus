# Forward secrecy (fase 4A)

## Que cambia

- El bundle de preclaves es ahora un formato firmado v2
  (`NEXUS/v2/prekey`): identidad, ML-KEM-1024, X25519, **generacion**
  monotona persistente, `issuedAt`, `expiresAt` (vida maxima 14 dias) e
  **ID de bundle** aleatorio de 16 bytes, todo cubierto por la firma
  Ed25519 de identidad. El bundle viaja dentro de la tarjeta v2 firmada.
- La iniciacion (`NEXUS/v2/init`, transcript `NEXUS/v2/transcript`, raiz
  `NEXUS/v2/root`) nombra la generacion e ID exactos del bundle usado; el
  receptor solo acepta ese bundle, nunca "cualquiera de los guardados"
  sin comprobarlo.
- Frescura: iniciaciones con fecha futura mas alla de 5 minutos o con mas
  de 72 horas se rechazan. Cada iniciacion aceptada deja su hash en el
  Vault (`initSeen/`) durante su ventana de validez: repetirla tras
  borrar la sesion o el contacto no crea una sesion nueva.
- Rotacion y borrado: al aceptar una sesion con el bundle vigente se
  genera uno nuevo para tarjetas futuras; la privada del bundle usado se
  borra tras 48 horas de gracia (para iniciaciones ya en vuelo) o al
  caducar, lo primero que ocurra. Nunca se conservan mas de 3 bundles y
  ninguno caducado. Comprometer el Vault despues de ese borrado no abre
  las sesiones iniciadas contra el bundle borrado.
- Las sesiones caducan tambien al abrir (14 dias desde su creacion; las
  guardadas mas viejas se descartan al cargar, no resucitan) y el TTL de
  paquete al recibir esta acotado a 7 dias.
- DH X25519 con secreto todo cero (clave de orden pequeno) se rechaza en
  ambos lados; claves/firmas Ed25519 nulas se rechazan al verificar.
- La copia de seguridad ya no incluia preclaves privadas (fase 3); al
  restaurar se genera un bundle nuevo con generacion mayor.

## Compatibilidad

- Todos deben actualizar a la vez y **regenerar la tarjeta**: las apps
  anteriores no parsean el bundle v2 y las nuevas no inician sesiones
  contra bundles legacy (sin generacion/caducidad), aunque los contactos
  guardados se siguen leyendo para no perder el historial.
- Las sesiones ya establecidas siguen abriendo paquetes (formato de
  paquete sin cambios) hasta su expiracion de 14 dias; las iniciaciones
  nuevas exigen el formato v2.
- Tras aceptar una sesion, tu tarjeta cambia (bundle nuevo): quien tenga
  la tarjeta anterior podra iniciar durante 48 horas; despues necesitara
  la tarjeta nueva.

## Queda para 4B

Contribucion efimera del receptor y confirmacion de clave ligada al
transcript, y ratchet hibrido DH/KEM periodico para post-compromise
security. Exigen un handshake en dos mensajes con estado pendiente, por
eso van separados: 4A no cambia el flujo de un solo mensaje inicial.
