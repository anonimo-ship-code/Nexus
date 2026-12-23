# Sealed sender (fase 5D)

## Qué cambia

- La iniciación de sesión ya no lleva la identidad del emisor en claro.
  Identidad, hora de creación y firma de iniciación viajan dentro de una
  envoltura AEAD (Kalyna-512-GCM) cuya clave se deriva por HKDF-SHA512 de
  los mismos secretos ML-KEM-1024 + X25519 de la sesión, con etiqueta de
  dominio propia (`NEXUS/v3/sealed-sender-key`) y AAD ligada a bundle
  id/generación, efímero X25519 y ciphertext KEM
  (`NEXUS/v3/sealed-sender`).
- Fuera de la envoltura solo quedan: efímero X25519, ciphertext KEM,
  generación e ID del bundle del receptor, nonce y la envoltura. Es decir,
  el relé/observador ve a qué bundle va dirigido —lo que la etiqueta del
  buzón ya revelaba— pero no quién abre la sesión ni cuándo se creó.
- La autenticación no se debilita: tras descifrar, el receptor verifica la
  firma Ed25519 sobre el transcript v3 (`NEXUS/v3/init-sealed`), la
  frescura (≤5 min de futuro, ≤72 h de edad), que el bundle era usable al
  crear la iniciación y que nombra exactamente ese bundle. El anti-replay
  persistente (`initSeen/`) y las cuotas siguen en pie; la cuota previa a
  autenticar pasa a ser global (120/h), porque el contacto aún no se conoce
  antes de descifrar, y el tope de sesiones por contacto se aplica tras
  autenticar.
- Un remitente desconocido se detecta tras descifrar: se avisa por huella y
  el frame se devuelve como desconocido (queda en el relé por si se añade
  el contacto), igual que antes pero sin identidad en claro para terceros.

## Compatibilidad (corte limpio para sesiones nuevas)

- El formato antiguo en claro **no se parsea**: no hay lectura dual ni
  confianza en un formato que filtra el emisor. Todos deben actualizar a la
  vez para iniciar sesiones nuevas, como en la 4B.
- Las sesiones ya abiertas no se tocan: el formato de paquetes de datos no
  cambia y siguen hasta caducar (14 días). Tarjetas y bundles no cambian;
  no hay que regenerar QR. El relé no cambia: para él la iniciación ya era
  un blob opaco en un buzón.
- Un cliente viejo que reciba una iniciación sellada la rechazará como
  malformada; uno nuevo rechaza la antigua igual. No hay degradación
  silenciosa a identidad en claro.

## Fase 5D2: sin `sessionId` constante en la cabecera

- La cabecera de datos pasa a versión 2, mismo tamaño (51 B): el campo que
  llevaba el `sessionId` en claro lleva ahora una etiqueta de enrutado
  rotativa, derivada por HKDF-SHA512 del secreto de buzón y atada por dentro
  a la sesión, la época del ratchet, el contador y la dirección
  (`NEXUS/v4/route/...`). Cada mensaje lleva una etiqueta distinta y sin el
  secreto no se puede predecir ni enlazar con la siguiente; el `sessionId`
  se queda dentro (transcripción del ratchet y Vault) y no sale al cable.
- El receptor enruta calculando la etiqueta esperada para el contador que
  trae el paquete en cada sesión viva (épocas pendiente, actual y anterior
  en vuelo) y solo abre la que coincide. Acotado por el máximo de sesiones.
- Compatibilidad: corte limpio en el formato de datos. Un cliente viejo
  rechaza la cabecera v2 y uno nuevo rechaza la v1, sin lectura dual que
  reabra el enlace. Todos deben actualizar a la vez para seguir hablando,
  también en sesiones ya abiertas; el estado guardado no cambia de formato,
  así que tras actualizar ambos lados la sesión continúa donde estaba. Los
  frames v1 que queden en el outbox sin entregar ya no los aceptará un
  cliente actualizado: conviene drenar el outbox antes de actualizar.
  Tarjetas, bundles, QR y relé no cambian.

## Residuos y siguientes pasos (5D3, no incluido)

1. CLAIM del relé enlaza etiquetas con identidad ante el relé. Sustituirlo
   por clave de reclamación rotativa derivada del secreto de buzón exige
   cambiar relé y clientes a la vez: diseño 5D3.
2. La etiqueta del buzón de iniciación sigue derivándose de la identidad
   del receptor (pública con su tarjeta): el relé sabe para quién es el
   buzón, aunque ya no quién deposita. Ocultar también eso exige buzones
   no derivables de datos públicos y otro mecanismo de descubrimiento.
3. Sin TLS: destinos, horarios y tamaños por bucket siguen visibles.
