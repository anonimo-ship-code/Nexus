# Dispositivos vinculados (D2)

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

## Qué no hace todavía (D3–D5)

- **D3**: fan-out por dispositivo al enviar, sesiones por par de
  dispositivos, recibos agregados y copia para tus otros dispositivos.
  En D2 los mensajes siguen yendo al primario; el ordenador vinculado
  aún no recibe la conversación de la cuenta.
- **D4**: sincronización de eventos (contactos/ajustes/leído/enviados),
  backfill de historial al vincular, semirreal por polling.
- **D5**: revocación y rotaciones, renovación de certificados, grupos por
  dispositivos, QR PNG en escritorio, instaladores.

Un ordenador comprometido no compromete la cuenta: no puede vincular
otros dispositivos ni firmar tarjetas. Revocar corta el futuro, no borra
lo ya sincronizado en ese ordenador (D5).
