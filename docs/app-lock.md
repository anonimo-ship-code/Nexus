# Bloqueo de app (fase 5B)

Sin cambio de protocolo ni dependencias nuevas. Bloqueo opcional,
desactivado por defecto, con la credencial del propio móvil
(PIN/patrón/contraseña/biometría según tenga configurado Android) vía
`KeyguardManager.createConfirmDeviceCredentialIntent`. Nexus no crea un
PIN propio ni guarda ningún secreto nuevo.

## Como funciona

- Interruptor en Ajustes: «Bloqueo de app: ACTIVADO/DESACTIVADO». Tanto
  activar como desactivar exigen confirmar la credencial del dispositivo
  una vez; si se cancela, no cambia nada.
- Si el móvil no tiene bloqueo seguro (`isDeviceSecure` falso), no se
  puede activar: el aviso explica que primero hay que poner PIN, patrón
  o contraseña en los ajustes de Android, y abre esos ajustes.
- Autobloqueo: en arranque en frío (proceso nuevo) y al volver a primer
  plano tras 60 segundos o más en segundo plano. Salidas breves (compartir,
  escanear un QR, cambiar de app un momento) no piden credencial; un
  móvil olvidado desbloqueado sí queda cubierto al minuto. En primer
  plano continuo no se re-bloquea.
- Pantalla de bloqueo propia mínima con `FLAG_SECURE`, sin contenido y
  botón «Desbloquear». Cancelar o fallar la credencial no deja pasar;
  Atrás manda la tarea entera a segundo plano en vez de enseñar la
  pantalla de debajo. Protege principal, chat (también entrando desde la
  notificación) y ajustes, con una sola pantalla de bloqueo aunque
  varias pantallas se reanuden seguidas.
- El servicio en segundo plano sigue recibiendo mensajes y la
  notificación sigue siendo generica (5A): el bloqueo es de la
  interfaz, no de la recepción.
- La preferencia se guarda en `SharedPreferences` (`app_lock_enabled`)
  y no es un secreto: quien tenga el móvil desbloqueado y confirme la
  credencial puede cambiarla, igual que puede cambiar el bloqueo del
  propio Android. Los tiempos de desbloqueo/segundo plano son solo
  estado del proceso; no se persisten.
- Si quitas el PIN/patrón del móvil en los ajustes de Android (eso ya
  exige desbloquear el móvil), el bloqueo de app se desactiva solo al
  volver, con aviso: sin credencial no hay nada contra lo que confirmar
  y mantenerlo seria un bloqueo permanente.

## Limites honestos

- Es una puerta de interfaz, no cifrado nuevo: la clave del Vault NO se
  liga a la autenticacion en 5B. Ligarla (clave Keystore con
  `setUserAuthenticationRequired`) exige migracion guiada de la clave
  actual y tiene riesgo real de perdida si algo sale mal; queda como
  paso posterior opcional y separado, no mezclado con esto.
- Con el proceso vivo y la app desbloqueada, quien coja el movil dentro
  de la ventana de 60 s en segundo plano (o en primer plano) entra: el
  bloqueo del propio Android sigue siendo la primera barrera.
- No sustituye a la frase de recuperacion ni protege contra un movil
  rooteado o con la sesion ya abierta por el dueño.

## Compatibilidad

- Nada cambia en la red ni en formatos: clientes y reles anteriores
  siguen hablando con esta version. No hay que regenerar tarjetas ni QR.
- `versionCode 10` / `0.10.0-phase5b`; 105 tests (5 nuevos de
  `AppLockPolicy`, logica pura sin Android).

## Fuera de 5B

- Clave del Vault ligada a autenticacion (migracion guiada, opcional).
- Recibos entregado/leido configurables, toggles de privacidad de 5A y
  caducidad del portapapeles: pendientes menores.
- 5C: metadatos de red (identidad del iniciador, sessionId constante,
  padding, polling), inventario Bluetooth, consentimiento de
  servicio/listener y cuotas de rele/malla visibles.
