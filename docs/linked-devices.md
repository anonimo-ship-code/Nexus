# Dispositivos vinculados (D2-D3)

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
  sigue hablando con el primario como siempre. Los grupos siguen por
  primario hasta D5.

## Qué no hace todavía (D4–D5)

- **D4**: sincronización de eventos (contactos/ajustes/leído/enviados),
  backfill de historial al vincular, semirreal por polling.
- **D5**: revocación y rotaciones, renovación de certificados, grupos por
  dispositivos, QR PNG en escritorio, instaladores.

Un ordenador comprometido no compromete la cuenta: no puede vincular
otros dispositivos ni firmar tarjetas. Revocar corta el futuro, no borra
lo ya sincronizado en ese ordenador (D5).
