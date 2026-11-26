# Modelo de amenazas — Fase 1

## Activos

Se protegen contenido, adjuntos, claves privadas, identidad, membresía de grupos, historial local y relación entre participantes. La disponibilidad es limitada: una partición total de red o la pérdida del umbral de fragmentos no puede resolverse con criptografía.

## Amenazas y mitigaciones

| Amenaza | Mitigación | Límite |
|---|---|---|
| Observador de red | Cifrado E2E, enlaces autenticados, sobres opacos | Puede inferir tráfico, tamaño y disponibilidad |
| MITM | Huellas verificables y firma del establecimiento | La huella debe verificarse por un canal fiable |
| Relé malicioso | Sin claves de contenido, TTL, cuotas | Puede retrasar, borrar o correlacionar |
| Replay/duplicado | ID aleatorio, contador y ventana anti-replay | Puede causar tráfico inútil |
| Nodo curioso | Cifrado antes de fragmentar, `k-de-n` | Puede negar servicio o conservar fragmentos opacos |
| Dispositivo robado | Base cifrada, Keystore y bloqueo opcional | Un dispositivo ya desbloqueado expone sus datos |
| Clave de sesión comprometida | Ratchet y rotación | No revoca texto ya visto |
| Cambio de identidad | Alerta bloqueante y huella | El usuario decide si el cambio es legítimo |
| Spam/Sybil | Solicitud de contacto, cuotas y antiabuso | No elimina todo abuso P2P |
| Miembro expulsado | Nueva época y claves | No borra copias históricas |
| Pérdida de nodos | Redundancia y renovación | No recupera por debajo de `k` |

## Fuera de alcance inicial

No se promete anonimato frente a un observador global, borrado remoto de copias ya recibidas, protección de un equipo comprometido mientras está abierto ni disponibilidad durante una partición total.

