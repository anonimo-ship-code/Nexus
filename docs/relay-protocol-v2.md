# Protocolo de rele v2 (fase 1A) y ACK/outbox (fase 1C)

Ver `diseno-fase1-1a-1c.md` del paquete de la fase para el diseno completo.
Resumen operativo:

- `PUT` (1) sin autenticar, con cuotas. `GET` (2) deprecado: el servidor
  responde error y no borra nada. `FETCH` (3) solo para tags sin reclamar
  (fragmentos de backup).
- `CLAIM` (4): el destinatario reclama su buzon firmando con su identidad.
  Buzon de iniciacion (`kind=0`) verificable por derivacion del tag y con
  prioridad sobre reclamaciones de sesion; buzon de sesion (`kind=1`)
  primera reclamacion hasta caducar (48 h; iniciacion 30 dias).
- `FETCH2` (5): lectura no destructiva troceada por cursor de secuencia,
  firmada, con timestamp (ventana 5 min) y nonce de un solo uso.
- `DELETE2` (6): borra solo las secuencias confirmadas por el propietario
  tras persistirlas localmente.
- Politica de borrado del cliente: AcceptedPersisted, Duplicate,
  RejectedExpired y RejectedInvalid se borran; RejectedUnknown e
  InternalError se conservan hasta el TTL.
- ACK TCP positivo solo con AcceptedPersisted/Duplicate. El outbox de
  textos 1:1 solo se vacia con recibo E2E ligado a messageId; ACK TCP o
  PUT en rele solo marcan SENT/IN_RELAY. Reintentos con backoff; en los
  reintentos se prefiere el rele. El receptor deduplica y reenvia recibo.
- Compatibilidad: rele y clientes se actualizan a la vez. Un cliente viejo
  no puede recoger correo (sin perderlo: queda en el rele). Tarjetas y
  sesiones no cambian en esta fase.
