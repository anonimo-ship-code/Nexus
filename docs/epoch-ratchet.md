# Ratchet de epocas (fase 4B)

## Que cambia

- Raiz v3 (`NEXUS/v3/root`): el handshake deriva tambien una clave raiz de
  sesion que alimenta el ratchet de epocas.
- Dentro de la sesion cifrada, cualquiera de los dos puede ofrecer claves
  efimeras frescas ML-KEM-1024 + X25519 (`REKEY_OFFER`); el otro responde
  con una encapsulacion y su propio efimero (`REKEY_ACCEPT`). Ambos derivan
  una raiz nueva (`NEXUS/v3/ratchet-root`, ligada a sesion, epoca y
  transcript) y cadenas nuevas por direccion (`NEXUS/v3/epoch-chains`).
- Las cadenas nuevas solo sustituyen a las actuales cuando un paquete de
  confirmacion sellado con ellas autentica (`REKEY_CONFIRM` + MAC
  `NEXUS/v3/confirm` ligado al transcript, y su ACK). Hasta entonces se
  sigue hablando con las cadenas actuales: el flujo asincrono por rele/mesh
  y la cola con recibo E2E no se bloquean esperando al otro.
- Al aceptar una iniciacion, el receptor ofrece una epoca nueva de
  inmediato: su contribucion efimera entra en la raiz y la confirmacion
  prueba que ambos derivaron la misma. El primer mensaje sigue viajando
  bajo la raiz del handshake (4A); todo lo posterior al cambio de epoca,
  no.
- Cadencia: epoca nueva cada 100 mensajes o 24 horas de sesion, lo que
  ocurra antes, al enviar texto. Un solo pendiente por sesion, caduca a
  los 7 dias; ofertas simultaneas se resuelven quedandose el iniciador de
  la sesion con el rol de oferente. Oferta duplicada reenvia la misma
  aceptacion; aceptacion duplicada se ignora.
- Paquetes en vuelo de la epoca anterior siguen abriendo: se conserva la
  cadena de recepcion anterior una epoca y cada paquete se prueba contra
  pendiente, actual y anterior, confirmando solo el estado que autentica.
  El anti-replay por contador y claves saltadas se mantiene por cadena.
- Claves X25519 de orden pequeno se rechazan en oferta y aceptacion
  (incluida la excepcion de Bouncy Castle). El estado pendiente y las
  claves privadas efimeras persisten en el Vault cifrado via export de
  sesion; al completar el cambio se borran.
- Grupos: el texto de grupo viaja por las sesiones pairwise, asi que el
  ratchet aplica por miembro sin cambiar el formato de grupo ni su epoch.

## Compatibilidad

- Todos deben actualizar a la vez: la raiz v3 cambia las cadenas desde la
  iniciacion, una app 4A no puede abrir sesiones iniciadas por una 4B ni
  al reves.
- Sesiones 4A ya abiertas en el Vault migran: export de 9 campos se lee
  con raiz legacy derivada igual en ambos lados y epoca 0; el ratchet
  funciona desde ahi. Siguen caducando a los 14 dias (7 para sellar).
- Tarjetas y bundles no cambian; no hace falta regenerar QR por la 4B.

## Residuos

- Comprometer el estado actual sigue abriendo la epoca actual y los
  paquetes en vuelo de la anterior retenida; la proteccion llega al
  completar la siguiente epoca con el otro en linea.
- Sin cabecera de epoca en el paquete (formato intacto): un paquete de
  hace dos epocas ya no abre, aunque no hubiera caducado su TTL.
- Si la confirmacion se pierde y nadie escribe, la epoca pendiente caduca
  a los 7 dias y se vuelve a ofrecer; mientras tanto se sigue en la
  epoca actual.
