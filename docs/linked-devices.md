# Dispositivos vinculados (D2-D5b)

Nexus de ordenador coexiste con el móvil como WhatsApp: misma cuenta,
dispositivos vinculados. La clave privada principal nunca sale del móvil.

## Qué hace D2

- Cada ordenador tiene su propia identidad de dispositivo y sus preclaves.
- El ordenador enseña una **solicitud de emparejamiento** (`nexuslink1:` /
  QR `NEXUSLINK1:`): bundle, nombre/plataforma, nonce y caducidad de
  10 minutos, firmada por su identidad de dispositivo.
- El móvil la escanea o la pega en **Ajustes > Dispositivos > Vincular un
  ordenador**, enseña nombre y huella, y solo vincula si el usuario
  confirma en el móvil.
- El primario registra el ordenador en su Vault y firma un **certificado
  de dispositivo** (`NEXUS/v3/device`, 90 días, época de revocación).
  La respuesta (`nexuslink2:` / QR `NEXUSLINK2:`) va sellada para la
  preclave del ordenador (ML-KEM-1024 + X25519) y atada al nonce: solo
  ese ordenador puede abrirla y no vale para otra solicitud.
- **Tarjeta v3** (`nexus3:` / `NEXUS3:`): alias, clave de cuenta,
  generación anti-rollback (comparte contador con la v2), época de
  revocación y lista de dispositivos (certificado + bundle + direcciones,
  máximo 5), firmada entera por la primaria. Un certificado caducado o de
  otra época invalida la tarjeta.
- Las tarjetas v2 se siguen leyendo como cuenta de un solo dispositivo y
  se siguen publicando para clientes viejos. Importar una v3 deja el
  contacto con la vista del primario.

## Qué hace D3

- **Fan-out por dispositivo**: enviar a un contacto cifra una copia por
  dispositivo de su tarjeta v3 (máximo 5), cada una con la sesión de ese
  par de aparatos y a su buzón. Un dispositivo apagado recoge la suya al
  volver sin bloquear a los demás.
- **Copia para tus otros dispositivos**: lo que mandas desde el móvil
  aparece como enviado en tu ordenador y al revés. Si ese aparato aún no
  conoce al contacto, la copia trae su tarjeta para poder responder (la
  sincronización de contactos como tal es D4).
- **El vinculado envía como la cuenta**: quien recibe resuelve la clave
  del dispositivo a su cuenta solo si está en la tarjeta v3 con
  certificado vivo y de la época de revocación vigente; una clave suelta
  no se resuelve a ninguna cuenta.
- **Recibos agregados**: entregado/leído cuando lo recibe/lee cualquier
  dispositivo del destinatario; el estado solo sube. Todas las copias
  comparten id de mensaje; el recibo nombra la copia en el cable.
- El 1:1 contra una tarjeta v2 no cambia de formato: un cliente viejo
  sigue hablando con el primario como siempre. Los grupos por dispositivos llegan en D5a.

## Qué hace D4

- **Foto inicial al vincular**: el primario manda al ordenador recién
  vinculado el alias de la cuenta, los contactos y el historial reciente
  (últimos 200 mensajes por conversación, máximo 2000 en total y 4 MiB),
  troceado en frames acotados. No hay que añadir contactos a mano.
- **Eventos en vivo** entre aparatos propios: contacto añadido o
  verificado, contacto borrado, alias de la cuenta, mensaje recibido,
  entregado/leído. Leer en un aparato marca leído en los demás y la copia
  propia deja de quedarse en «enviado».
- Todo viaja como payload `SYNC` dentro de la sesión cifrada de ese par
  de aparatos (sealed sender intacto): el relé ve buzones de dispositivo,
  no contenido ni enlaces nuevos. Solo se acepta `SYNC` de un dispositivo
  de la propia cuenta con certificado vivo; un contacto normal que lo
  mande se rechaza.
- Eventos idempotentes con reloj lógico: aplicar dos veces no duplica,
  un borrado más nuevo gana a una foto vieja y el estado de un mensaje
  solo sube. Si un vinculado arranca sin haber recibido nunca la foto,
  la pide al primario.
- Al vincular otro ordenador, los demás aparatos reciben la tarjeta v3
  nueva para que su fan-out lo incluya.
- Puerto, relés y direcciones son de cada aparato y no se sincronizan.
  Los grupos por dispositivos llegan en D5a.

## Qué hace D5a

- **Revocación desde el móvil** (Ajustes > Dispositivos > Revocar, con
  confirmación): sube la época de revocación, reemite los certificados de
  los dispositivos que quedan, borra sesiones y cola hacia el revocado,
  rota la epoch de los grupos que administras y reparte la tarjeta v3
  nueva a cada dispositivo de tus contactos y a tus otros aparatos. Al
  aplicarla, los contactos purgan al revocado: deja de recibir fan-out y
  de resolverse como la cuenta, sin poder impedirlo. Una tarjeta de época
  vieja se rechaza como rollback.
- Al revocado se le manda un último aviso y un cliente honesto se
  desvincula solo. Lo ya sincronizado en ese ordenador no se puede borrar
  a distancia: revocar corta el futuro, no el pasado, y así se dice en la
  UI.
- **Renovación de certificados**: el primario renueva los que caducan en
  30 días o menos (al arrancar, a mano en Ajustes, o cuando un vinculado
  pide la foto de sincronización) y el vinculado adopta el suyo nuevo.
- **Grupos por dispositivos**: copia por aparato de cada miembro con id
  común, estado e historial de grupo sincronizados, y epoch de grupo
  rotada al revocar. Administrar un grupo sigue siendo del primario; un
  vinculado sí puede enviar al grupo como la cuenta.

## Qué hace D5b

- **QR PNG en escritorio**: la GUI enseña la solicitud de vinculación y
  tu tarjeta como QR en pantalla y los guarda en PNG; la CLI hace lo
  mismo con `--qr-png` y lee tarjetas/respuestas desde una imagen con
  `--qr-image`. Si un texto no cabe en un QR (los bundles post-cuánticos
  son grandes), se dice y el texto de siempre sigue valiendo.
- **Notificaciones nativas** en la GUI con la bandeja del sistema, solo
  mientras está abierta. Por defecto el aviso es genérico, sin remitente
  ni texto, como en Android; enseñar el contenido es un opt-in explícito
  que no se guarda entre sesiones.
- **Autobloqueo GUI** por inactividad (1, 5 o 15 minutos, o nunca; por
  defecto 5) y botón «Bloquear ahora»: para la red, suelta el motor y
  vuelve a pedir la contraseña, que no se guarda en ningún sitio. Como el
  bloqueo de app de Android, corta la sesión visible; no borra de la
  memoria del proceso cada clave ya cargada.
- **Instaladores en CI**: MSI en Windows, DMG en macOS y DEB en Linux
  desde Actions, cada uno construido en su sistema, con su SHA-256 al
  lado. Sin firma de instalador todavía: SmartScreen y Gatekeeper
  avisarán la primera vez (firmarlos es D6 y cuesta dinero).

Un ordenador comprometido no compromete la cuenta: no puede vincular
otros dispositivos ni firmar tarjetas. Revocar corta el futuro, no borra
lo ya sincronizado en ese ordenador.
