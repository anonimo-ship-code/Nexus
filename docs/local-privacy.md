# Privacidad local (fase 5A)

Sin cambio de protocolo ni dependencias nuevas. Privacidad por defecto,
sin ajustes nuevos: lo que se oculta, se oculta siempre.

## Que cambia

- `FLAG_SECURE` en las tres pantallas (principal, chat, ajustes) y en los
  dialogos sensibles (tarjeta, QR, huella, anadir contacto, invitacion de
  grupo, miembros, copia/restauracion y aviso de cierre): sin capturas ni
  miniatura en recientes. Consecuencia buscada: tampoco puedes capturar
  tu QR para compartirlo; usa Compartir/Copiar.
- Campos de contrasena y frase de recuperacion con tipo password, sin
  sugerencias ni autocompletado y sin guardarse en el estado de la vista;
  boton Mostrar/Ocultar explicito en cada campo secreto.
- La frase de recuperacion nueva nace oculta: el dialogo muestra solo el
  aviso y los fragmentos guardados hasta pulsar «Mostrar frase».
- Notificaciones de mensaje genericas siempre: «Nuevo mensaje en Nexus»,
  sin remitente, grupo ni contenido, con version publica oculta en
  pantalla bloqueada y un solo ID de notificacion (no se acumula una por
  conversacion). Tocar abre la conversacion del ultimo aviso.
- Portapapeles: abrir «Anadir contacto» ya no lo lee; solo se lee al
  pulsar «Pegar tarjeta». Al copiar tarjeta o aviso de cierre, el clip se
  marca sensible en Android 13+ (`EXTRA_IS_SENSITIVE`), asi el sistema no
  muestra su vista previa. Ojo: marcarlo sensible no impide que otra app
  en primer plano lo lea ni lo caduca; borra el portapapeles tras pegar
  la tarjeta en otro sitio si te preocupa.
- La lista principal ya no muestra el inicio del ultimo mensaje: solo
  alias (con verificado/tarjeta antigua) y nombre de grupo.
- Crash minimizado: `last_crash.txt` guarda solo hora y clase del error,
  sin mensaje ni stacktrace. Un crash antiguo con stacktrace se descarta
  sin mostrarlo al actualizar. Se pierde detalle de depuracion a cambio
  de no guardar contenido en claro; el aviso sigue pudiendo copiarse
  (hora + tipo) para reportarlo.

## Compatibilidad

- Nada cambia en la red: clientes y reles de fases anteriores siguen
  hablando con esta version. No hay que regenerar tarjetas ni QR.
- `versionCode 9` / `0.9.0-phase5a`; 100 tests (3 nuevos de
  `CrashSummary`, logica pura sin Android).

## Fuera de 5A (5B/5C)

- 5B: bloqueo de app con biometria/PIN y autobloqueo, clave del Vault
  ligada a autenticacion, recibos configurables y caducidad del
  portapapeles si se hace sin romper el pegado.
- 5C: metadatos de red (identidad del iniciador, sessionId constante,
  padding, polling), inventario Bluetooth, consentimiento de
  servicio/listener y cuotas de rele/malla visibles.
