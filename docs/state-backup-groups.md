# Estado, backup y grupos (fase 3)

- Restaurar una copia **sustituye** el estado: no se mezcla con la identidad,
  contactos, sesiones ni outbox anteriores. Las sesiones y el outbox no viajan
  en la copia y se borran al restaurar; las preclaves se rotan tras restaurar
  (la tarjeta cambia: hay que repartirla de nuevo).
- El Vault escribe con temporal + `fsync` + rename sin borrar el original
  válido antes de confirmar el nuevo, y lleva un contador de generación
  autenticado. Sin un ancla externa (Keystore) un atacante que sustituya el
  archivo entero por una copia antigua sigue sin ser detectable: el contador
  solo hace visible el retroceso si algo externo recuerda el valor.
- Backup `NXB2`: los metadatos del fragmento (k, n, índice, longitud, salt,
  coste scrypt) van dentro del AAD. `collect()` recoge todos los fragmentos
  candidatos de todos los relés y `recover()` prueba grupos/combinaciones:
  un fragmento envenenado o de otra copia no bloquea la recuperación si
  quedan k válidos. Los fragmentos `NXB1` antiguos se siguen pudiendo
  restaurar. Crear copia exige al menos 3 relés distintos y que se guarden
  al menos k fragmentos; si no, no se muestra la frase.
- Grupos: una invitación (o reingreso tras expulsión/salida) queda
  **pendiente** hasta que el usuario la acepta; los miembros de grupo ya no
  se convierten automáticamente en contactos directos. Cada mensaje de
  grupo lleva la época exacta y el hash del estado vigente: mensajes de
  época vieja se rechazan (los clientes anteriores a la fase 3 no pueden
  enviar mensajes de grupo legibles para clientes nuevos). Si el admin
  sustituye la identidad de un miembro por otra con el mismo alias, la
  actualización se bloquea y se avisa.
- Borrar un contacto puede borrar también su historial si el usuario lo elige.
