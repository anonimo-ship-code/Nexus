# Protocolo de rele v3 (fases 1A, 1C i 5D3)

- `PUT` (1) sin autenticar, con cuotas. `GET` (2) deprecado: el servidor
  responde error y no borra nada. `FETCH` (3) solo para tags sin reclamar
  (fragmentos de backup).
- `CLAIM` (7), `FETCH` paginado (8) i `DELETE` (9) de la fase 5D3: el
  dueño de un buzon es una clave efimera derivada de la seed de identidad
  i de la etiqueta; el rele no ve identidades ni enlaza buzones. Los
  opcodes v2 (4/5/6), firmados con la identidad, se rechazan.
- Primer claim gana asta caducar; lectura no destructiva por cursor,
  timestamp con ventana de 5 min i nonce de un solo uso; borrado solo de
  secuencias confirmadas por el dueño tras persistirlas.
- Compatibilidad: rele i clientes se actualizan a la vez. Un cliente viejo
  no puede recoger correo en un rele nuevo (queda guardado asta el TTL).
  Tarjetas, QR i sesiones no cambian.
